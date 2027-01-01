//! Read-only status inspection for `ord workspace list --status`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::agent_scope::uncovered_paths;
use pqvcs_cli_engine::commands::run_meta::{probe_active_run_lock, read_run_metadata};
use pqvcs_cli_engine::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::tree::{TreeCache, TreeStatsIndex};

const SECONDARY_LOCK_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_STATUS_SCANS: usize = 64;

struct ActiveRunInfo {
    run_id: String,
    input_view: Option<ObjectId>,
    delegation: Option<DelegationRecord>,
}

struct WorkspaceStatusRow {
    name: String,
    current: bool,
    change_id: String,
    rev_hex: String,
    revision: String,
    time: u64,
    description: Vec<u8>,
    path: Option<PathBuf>,
    available: bool,
    unavailable_reason: Option<String>,
    active_runs: Vec<String>,
    dirty_count: u64,
    out_of_scope_count: u64,
    has_conflict: bool,
    stale: bool,
}

/// Renders `ord workspace list --status` (human or JSON) strictly read-only.
pub(super) fn list_with_status(
    repo: &Repo,
    idx: &OpIndex,
    entries: &[(String, ObjectId, bool)],
    ctx: &RunContext,
) -> Result<(), CliError> {
    let active_by_ws = collect_active_runs_by_workspace(repo, idx)?;
    let local_stats = TreeStatsIndex::load(repo);
    let mut primary_tree_cache = TreeCache::new(repo.store());
    primary_tree_cache.seed_stats_from_index(&local_stats);
    let mut rows = Vec::with_capacity(entries.len());

    for (scan_idx, (name, view_rev, current)) in entries.iter().enumerate() {
        let change = load_change(repo, view_rev)?;
        let change_id = change.id.render();
        let rev_hex = hex::encode(view_rev.digest());
        let revision = format_object_id(view_rev);
        let active_infos = active_by_ws.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let active_runs: Vec<String> = active_infos.iter().map(|r| r.run_id.clone()).collect();

        let inspection = if scan_idx < MAX_STATUS_SCANS {
            inspect_workspace(
                repo,
                idx,
                name,
                view_rev,
                &change,
                active_infos,
                &local_stats,
                &mut primary_tree_cache,
            )?
        } else {
            WorkspaceInspection {
                path: workspace_registry::read_workspace_root(repo.dir(), name)
                    .ok()
                    .flatten(),
                available: false,
                unavailable_reason: Some("status scan limit reached".to_owned()),
                dirty_count: 0,
                out_of_scope_count: 0,
                has_conflict: primary_tree_cache.has_conflict(&change.tree)?,
                stale: false,
            }
        };

        rows.push(WorkspaceStatusRow {
            name: name.clone(),
            current: *current,
            change_id,
            rev_hex,
            revision,
            time: change.time,
            description: change.description,
            path: inspection.path,
            available: inspection.available,
            unavailable_reason: inspection.unavailable_reason,
            active_runs,
            dirty_count: inspection.dirty_count,
            out_of_scope_count: inspection.out_of_scope_count,
            has_conflict: inspection.has_conflict,
            stale: inspection.stale,
        });
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "workspace list", |w| {
            w.object(|o| {
                o.field_array("workspaces", |a| {
                    for row in &rows {
                        a.object(|item| {
                            item.field_str("name", &row.name);
                            item.field_bool("current", row.current);
                            item.field_str("change_id", &row.change_id);
                            item.field_str("revision", &row.revision);
                            item.field_str("description", &escape(&row.description));
                            item.field_opt_str(
                                "path",
                                row.path
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .as_deref(),
                            );
                            item.field_bool("available", row.available);
                            item.field_str(
                                "availability",
                                if row.available {
                                    "available"
                                } else {
                                    "unavailable"
                                },
                            );
                            item.field_opt_str(
                                "unavailable_reason",
                                row.unavailable_reason
                                    .as_ref()
                                    .map(|r| escape(r.as_bytes()))
                                    .as_deref(),
                            );
                            item.field_opt_str(
                                "active_run",
                                row.active_runs.first().map(String::as_str),
                            );
                            item.field_array("active_runs", |runs| {
                                for id in &row.active_runs {
                                    runs.str(id);
                                }
                            });
                            item.field_u64("dirty_count", row.dirty_count);
                            item.field_u64("out_of_scope_count", row.out_of_scope_count);
                            item.field_bool("has_conflict", row.has_conflict);
                            item.field_bool("stale", row.stale);
                        });
                    }
                });
            });
        });
    }

    let change_unique =
        shortest_unique_prefixes(rows.iter().map(|r| r.change_id.as_str()), MIN_UNIQUE_PREFIX);
    let rev_unique =
        shortest_unique_prefixes(rows.iter().map(|r| r.rev_hex.as_str()), MIN_UNIQUE_PREFIX);
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    for row in &rows {
        let marker = if row.current {
            style.working_copy("*")
        } else {
            " ".to_owned()
        };
        let change_u = change_unique
            .get(&row.change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(&row.rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let change_styled = style.format_unique_prefix(
            prefix(&row.change_id, CHANGE_PREFIX),
            change_u,
            Style::change_id_unique,
        );
        let rev_styled = style.format_unique_prefix(
            prefix(&row.rev_hex, HEX_PREFIX),
            rev_u,
            Style::revision_id_unique,
        );
        let time_styled = style.timestamp(&format_timestamp(row.time, presentation.time, now_ms));
        let badges = format_status_badges(row, style);
        let desc = if row.description.is_empty() {
            style.dim("(no description)")
        } else {
            escape(&row.description)
        };
        if badges.is_empty() {
            let _ = writeln!(
                out,
                "{marker} {}: {change_styled} {rev_styled}  {time_styled}  {desc}",
                style.branch_badge(&escape(row.name.as_bytes())),
            );
        } else {
            let _ = writeln!(
                out,
                "{marker} {}: {change_styled} {rev_styled}  {badges}  {time_styled}  {desc}",
                style.branch_badge(&escape(row.name.as_bytes())),
            );
        }
    }
    ctx.print_paged(&out)
}

fn format_status_badges(row: &WorkspaceStatusRow, style: Style) -> String {
    let mut parts = Vec::new();
    if !row.available {
        parts.push(style.conflict("[unavailable]"));
    }
    if let Some(first_run) = row.active_runs.first() {
        let pfx = prefix(first_run, RUN_PREFIX);
        if row.active_runs.len() > 1 {
            parts.push(style.ok(&format!(
                "[run:{pfx}+{}]",
                row.active_runs.len().saturating_sub(1)
            )));
        } else {
            parts.push(style.ok(&format!("[run:{pfx}]")));
        }
    }
    if row.available && row.dirty_count > 0 {
        parts.push(style.modified(&format!("[dirty:{}]", row.dirty_count)));
    }
    if row.out_of_scope_count > 0 {
        parts.push(style.conflict(&format!("[out-of-scope:{}]", row.out_of_scope_count)));
    }
    if row.has_conflict {
        parts.push(style.conflict("[conflict]"));
    }
    if row.stale {
        parts.push(style.modified("[stale]"));
    }
    parts.join(" ")
}

struct WorkspaceInspection {
    path: Option<PathBuf>,
    available: bool,
    unavailable_reason: Option<String>,
    dirty_count: u64,
    out_of_scope_count: u64,
    has_conflict: bool,
    stale: bool,
}

#[allow(clippy::too_many_arguments)]
fn inspect_workspace(
    primary_repo: &Repo,
    idx: &OpIndex,
    name: &str,
    view_rev: &ObjectId,
    change: &Change,
    active_runs: &[ActiveRunInfo],
    local_stats: &TreeStatsIndex,
    primary_tree_cache: &mut TreeCache<'_>,
) -> Result<WorkspaceInspection, CliError> {
    let (path, opened_repo) = if name == primary_repo.workspace_name() {
        (Some(primary_repo.root().to_path_buf()), None)
    } else {
        let root = match workspace_registry::read_workspace_root(primary_repo.dir(), name) {
            Ok(Some(root)) => root,
            Ok(None) => {
                return unavailable_inspection(
                    primary_tree_cache,
                    None,
                    change,
                    format!("workspace '{name}' root is not registered"),
                );
            }
            Err(err) => {
                return unavailable_inspection(
                    primary_tree_cache,
                    None,
                    change,
                    format!("workspace '{name}' registry error: {err}"),
                );
            }
        };
        if !root.is_dir() {
            let reason = format!(
                "workspace root '{}' does not exist or is not a directory",
                root.display()
            );
            return unavailable_inspection(primary_tree_cache, Some(root), change, reason);
        }
        match Repo::open_with_options(
            &root,
            LockMode::Read,
            Some(SECONDARY_LOCK_TIMEOUT),
            Some("workspace list --status"),
        ) {
            Ok(ws_repo) => {
                if !same_primary_dir(ws_repo.dir(), primary_repo.dir()) {
                    let reason = format!(
                        "workspace root '{}' points to a different repository",
                        root.display()
                    );
                    return unavailable_inspection(primary_tree_cache, Some(root), change, reason);
                }
                (Some(root), Some(ws_repo))
            }
            Err(err) => {
                let reason = format!("cannot open workspace '{name}': {err}");
                return unavailable_inspection(primary_tree_cache, Some(root), change, reason);
            }
        }
    };

    let target_repo = opened_repo.as_ref().unwrap_or(primary_repo);
    let stale = target_repo
        .read_wc_rev()
        .ok()
        .flatten()
        .is_some_and(|recorded| recorded != *view_rev);

    let overlay = ScanOverlayStore::new(target_repo.store(), target_repo.config().hash);
    let scan = match pqvcs_cli_engine::wc::scan::scan_revision_with_store_for_status(
        target_repo,
        idx,
        &overlay,
    ) {
        Ok(scan) => scan,
        Err(err) => {
            return unavailable_inspection(
                primary_tree_cache,
                path,
                change,
                format!("failed to scan workspace: {err}"),
            );
        }
    };

    let (live_tree, dirty_entries, has_conflict, mut overlay_cache) =
        if let Some((ref new_view, _)) = scan.changed {
            let wc_id = target_repo.workspace_working_copy(new_view)?;
            let live_tree = Change::decode(&overlay.get(wc_id)?)
                .map_err(KernelError::from)?
                .tree;
            let mut tree_cache = TreeCache::new(&overlay);
            tree_cache.seed_stats_from_index(local_stats);
            let mut dirty_entries = BTreeMap::new();
            tree_cache.diff_entries_into(&change.tree, &live_tree, &mut |p, e| {
                dirty_entries.insert(p, e);
            })?;
            let has_conflict = tree_cache.has_conflict(&live_tree)?;
            (live_tree, dirty_entries, has_conflict, Some(tree_cache))
        } else {
            let has_conflict = primary_tree_cache.has_conflict(&change.tree)?;
            (change.tree.clone(), BTreeMap::new(), has_conflict, None)
        };
    let dirty_count = u64::try_from(dirty_entries.len()).unwrap_or(u64::MAX);

    let mut out_of_scope_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
    for run in active_runs {
        let Some(ref delegation) = run.delegation else {
            continue;
        };
        let mut run_paths: BTreeSet<Vec<u8>> = dirty_entries.keys().cloned().collect();
        if let Some(ref input_view_id) = run.input_view
            && let Ok(before_view_bytes) = overlay.get(input_view_id)
            && let Ok(before_view) = View::decode(&before_view_bytes)
        {
            let before_wc = before_view
                .workspace(name.as_bytes())
                .unwrap_or_else(|| before_view.default_working_copy());
            if let Ok(before_change_bytes) = overlay.get(before_wc)
                && let Ok(before_change) = Change::decode(&before_change_bytes)
            {
                if let Some(c) = overlay_cache.as_mut() {
                    let _ = c.diff_entries_into(&before_change.tree, &live_tree, &mut |p, _| {
                        run_paths.insert(p);
                    });
                } else {
                    let _ = primary_tree_cache.diff_entries_into(
                        &before_change.tree,
                        &live_tree,
                        &mut |p, _| {
                            run_paths.insert(p);
                        },
                    );
                }
            }
        }
        let check_list: Vec<Vec<u8>> = run_paths.into_iter().collect();
        for oos in uncovered_paths(
            delegation,
            &primary_repo.config().repository,
            ActionType::Land,
            &check_list,
        ) {
            out_of_scope_paths.insert(oos);
        }
    }
    let out_of_scope_count = u64::try_from(out_of_scope_paths.len()).unwrap_or(u64::MAX);

    Ok(WorkspaceInspection {
        path,
        available: true,
        unavailable_reason: None,
        dirty_count,
        out_of_scope_count,
        has_conflict,
        stale,
    })
}

fn unavailable_inspection(
    primary_tree_cache: &mut TreeCache<'_>,
    path: Option<PathBuf>,
    change: &Change,
    reason: String,
) -> Result<WorkspaceInspection, CliError> {
    let has_conflict = primary_tree_cache.has_conflict(&change.tree)?;
    Ok(WorkspaceInspection {
        path,
        available: false,
        unavailable_reason: Some(reason),
        dirty_count: 0,
        out_of_scope_count: 0,
        has_conflict,
        stale: false,
    })
}

fn collect_active_runs_by_workspace(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<HashMap<String, Vec<ActiveRunInfo>>, CliError> {
    let mut by_ws: HashMap<String, Vec<ActiveRunInfo>> = HashMap::new();
    for op in idx.ops().iter().rev() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run_bytes) = op.run.as_deref() else {
            continue;
        };
        let Ok(run16) = <[u8; 16]>::try_from(run_bytes) else {
            continue;
        };
        if !probe_active_run_lock(repo, &run16)? {
            continue;
        }
        let meta = read_run_metadata(repo, run_bytes);
        let ws_name = meta
            .workspace_name
            .unwrap_or_else(|| Repo::DEFAULT_WORKSPACE_NAME.to_owned());
        let delegation = idx.operation(op.position).ok().and_then(|rec| {
            rec.delegation
                .as_deref()
                .and_then(|named| super::log::read_delegation_record(repo, run_bytes, named))
        });
        by_ws.entry(ws_name).or_default().push(ActiveRunInfo {
            run_id: hex::encode(run_bytes),
            input_view: op.input_view.clone(),
            delegation,
        });
    }
    Ok(by_ws)
}

fn same_primary_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}
