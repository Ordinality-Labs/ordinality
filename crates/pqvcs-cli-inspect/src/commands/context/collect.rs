//! Read-only data collection for `ord context`.
//!
//! Operates strictly under an already-acquired [`crate::repo::LockMode::Read`]
//! lock without taking snapshots, writing `.ord/` or `.git/`, or touching
//! signing keys or `ORD_AGENT_KEY`.

use std::path::PathBuf;

use pqvcs_cli_core::agent_policy::ResolvedSandboxPolicy;
use pqvcs_cli_core::tree_path::{path_matches_prefix, paths_for_repo, resolve_path_filter};
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_engine::blast_radius::{BlastRadiusHeadroom, BlastRadiusMeasurement};
use pqvcs_cli_engine::commands::diff_core::{
    compute_tree_diffs, DiffDetail, DiffOptions, FileDiff,
};
use pqvcs_cli_engine::commands::integrate::load_change;
use pqvcs_cli_git::git::remotes::BranchUpstream;
use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::KernelError;

use super::active_run::active_run_id_from_env;
use super::collect_sections::{
    collect_agent_section, collect_branches_section, collect_log_section,
    collect_workspaces_section, index_branches_by_rev,
};
use super::{ContextArgs, ContextSection};
use crate::commands::bisect::BisectState;
use crate::commands::log::{prefix, CHANGE_PREFIX};
use crate::commands::status::{
    bisect::BisectStatus,
    collect_status_with_store_and_view, emit_scan_warnings, revision_full, revision_prefix,
    snapshot::{scan_read_only, ReadOnlyScan},
    StatusReport,
};
use crate::commands::{open_index_read_only, BridgeContext, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;

pub(crate) struct IdentitySection {
    pub(crate) repo_root: String,
    pub(crate) workspace: String,
    pub(crate) working_copy_id: String,
    pub(crate) working_copy_prefix: String,
    pub(crate) parent: Option<String>,
    pub(crate) parent_prefix: Option<String>,
    pub(crate) git_colocated: bool,
}

pub(crate) struct ActiveRunSummary {
    pub(crate) run_id: String,
    pub(crate) run_id_prefix: String,
    pub(crate) workload: Option<String>,
    pub(crate) scope: Vec<String>,
    pub(crate) deny_paths: Vec<String>,
    pub(crate) description: Option<String>,
    pub(crate) workspace: Option<String>,
    pub(crate) active: bool,
    pub(crate) remaining_ttl: Option<String>,
    pub(crate) remaining_ttl_ms: Option<u64>,
    pub(crate) expired: Option<bool>,
    pub(crate) max_files: Option<u64>,
    pub(crate) max_lines: Option<u64>,
    pub(crate) max_bytes: Option<u64>,
    pub(crate) usage: BlastRadiusMeasurement,
    pub(crate) headroom: BlastRadiusHeadroom,
    pub(crate) exceeded: bool,
}

pub(crate) struct AgentPolicySummary {
    pub(crate) profile: Option<String>,
    pub(crate) name: String,
    pub(crate) ttl: String,
    pub(crate) ttl_ms: u64,
    pub(crate) timeout: Option<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) on_scope_violation: &'static str,
    pub(crate) remote_actions: &'static str,
    pub(crate) max_files: Option<u64>,
    pub(crate) max_lines: Option<u64>,
    pub(crate) max_bytes: Option<u64>,
    pub(crate) scope: Vec<String>,
    pub(crate) deny_paths: Vec<String>,
    pub(crate) sandbox_policy: ResolvedSandboxPolicy,
    pub(crate) profiles: Vec<String>,
}

pub(crate) struct DeadRunSummary {
    pub(crate) run_id: String,
    pub(crate) run_id_prefix: String,
    pub(crate) workspace: String,
    pub(crate) description: Option<String>,
    pub(crate) started_at: u64,
    pub(crate) recovery: String,
}

pub(crate) struct RecentRunSummary {
    pub(crate) run_id: String,
    pub(crate) run_id_prefix: String,
    pub(crate) status: &'static str,
    pub(crate) workspace: String,
    pub(crate) description: Option<String>,
    pub(crate) started_at: u64,
    pub(crate) ended_at: Option<u64>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) discarded: bool,
}

pub(crate) struct AgentSection {
    pub(crate) active_run: Option<ActiveRunSummary>,
    pub(crate) policy: AgentPolicySummary,
    pub(crate) dead_runs: Vec<DeadRunSummary>,
    pub(crate) recent_runs: Vec<RecentRunSummary>,
}

pub(crate) struct DiffstatSummary {
    pub(crate) files_changed: usize,
    pub(crate) insertions: usize,
    pub(crate) deletions: usize,
    pub(crate) binary_files: usize,
}

pub(crate) struct DiffstatSection {
    pub(crate) summary: DiffstatSummary,
    pub(crate) files: Vec<FileDiff>,
}

pub(crate) struct BranchEntry {
    pub(crate) name: String,
    pub(crate) revision: String,
    pub(crate) revision_prefix: String,
    pub(crate) change_id: String,
    pub(crate) change_id_prefix: String,
    pub(crate) active: bool,
    pub(crate) upstream: Option<BranchUpstream>,
}

pub(crate) struct StackItem {
    pub(crate) change_id: String,
    pub(crate) change_id_prefix: String,
    pub(crate) revision: String,
    pub(crate) revision_prefix: String,
    pub(crate) branches: Vec<String>,
    pub(crate) description: String,
}

pub(crate) struct BranchesSection {
    pub(crate) head_state: &'static str,
    pub(crate) active_branch: Option<String>,
    pub(crate) stack: Vec<StackItem>,
    pub(crate) branches: Vec<BranchEntry>,
}

pub(crate) struct RevisionSummary {
    pub(crate) change_id: String,
    pub(crate) change_id_prefix: String,
    pub(crate) revision: String,
    pub(crate) revision_prefix: String,
    pub(crate) time_ms: u64,
    pub(crate) description: String,
    pub(crate) branches: Vec<String>,
    pub(crate) is_working_copy: bool,
}

pub(crate) struct LogSection {
    pub(crate) limit: usize,
    pub(crate) revisions: Vec<RevisionSummary>,
}

pub(crate) struct WorkspaceSummary {
    pub(crate) name: String,
    pub(crate) current: bool,
    pub(crate) change_id: String,
    pub(crate) change_id_prefix: String,
    pub(crate) revision: String,
    pub(crate) revision_prefix: String,
    pub(crate) description: String,
    pub(crate) path: Option<PathBuf>,
    pub(crate) available: bool,
    pub(crate) active_runs: Vec<String>,
    pub(crate) has_conflict: bool,
    pub(crate) stale: bool,
}

pub(crate) struct WorkspacesSection {
    pub(crate) current: String,
    pub(crate) workspaces: Vec<WorkspaceSummary>,
}

pub(crate) struct ContextPacket {
    pub(crate) identity: IdentitySection,
    pub(crate) paths: Vec<String>,
    pub(crate) agent: Option<AgentSection>,
    pub(crate) status: Option<StatusReport>,
    pub(crate) diffstat: Option<DiffstatSection>,
    pub(crate) branches: Option<BranchesSection>,
    pub(crate) log: Option<LogSection>,
    pub(crate) workspaces: Option<WorkspacesSection>,
}

pub(crate) fn collect_context(
    repo: &Repo,
    args: &ContextArgs,
    ctx: &RunContext,
) -> Result<ContextPacket, CliError> {
    let enabled = args.enabled_sections();
    let include = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
    let display_paths: Vec<String> = include
        .iter()
        .map(|p| {
            if p.is_empty() {
                ".".to_owned()
            } else {
                escape(p)
            }
        })
        .collect();
    let folding = repo.config().name_folding();
    let idx = open_index_read_only(repo)?;
    let bisect = BisectState::load(repo)?
        .as_ref()
        .map(BisectStatus::from_state);
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);

    // Always reuse the read-only scan pipeline when status or diffstat is enabled,
    // or when an active agent run is present and the agent section is enabled.
    let has_active_run =
        enabled.contains(&ContextSection::Agent) && active_run_id_from_env().is_some();
    let need_scan = enabled.contains(&ContextSection::Status)
        || enabled.contains(&ContextSection::Diffstat)
        || has_active_run;
    let (view, wc_rev, wc_change, status_report, mut bridge, has_view_override, cached_wc_rev) =
        if need_scan {
            let ReadOnlyScan {
                view_override,
                report,
                mut bridge,
                observed_wc_rev,
            } = scan_read_only(repo, &idx, &overlay, bisect.as_ref())?;
            let has_view_override = view_override.is_some();
            let effective_view = match &view_override {
                Some(v) => v.clone(),
                None => {
                    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                        "context needs the init operation first",
                    ))?;
                    load_view(&overlay, view_id)?
                }
            };
            let wc_rev = repo.workspace_working_copy(&effective_view)?.clone();
            let wc_change = load_change(&overlay, &wc_rev)?;
            let mut warnings = Vec::new();
            // Always collect non-portability scan warnings into StatusReport.warnings
            // so stdout counts and rendered warning lines stay consistent in both
            // text and JSON modes without emitting duplicate stderr warnings.
            emit_scan_warnings(&report, true, ctx, &mut warnings);
            let status_report = if enabled.contains(&ContextSection::Status) {
                let mut status = collect_status_with_store_and_view(
                    repo,
                    &overlay,
                    &idx,
                    view_override,
                    bisect,
                    &report,
                    &mut bridge,
                    warnings,
                )?;
                filter_status_report(&mut status, &include, folding)?;
                Some(status)
            } else {
                None
            };
            (
                effective_view,
                wc_rev,
                wc_change,
                status_report,
                bridge,
                has_view_override,
                observed_wc_rev,
            )
        } else {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "context needs the init operation first",
            ))?;
            let effective_view = load_view(repo.store(), view_id)?;
            let wc_rev = repo.workspace_working_copy(&effective_view)?.clone();
            let wc_change = load_change(repo.store(), &wc_rev)?;
            (
                effective_view,
                wc_rev,
                wc_change,
                None,
                BridgeContext::default(),
                false,
                None,
            )
        };

    let git_colocated = bridge.is_colocated(repo);
    let wc_id = wc_change.id.render();
    let wc_prefix = prefix(&wc_id, CHANGE_PREFIX).to_owned();
    let parent_rev = wc_change.parents.first().cloned();
    let identity = IdentitySection {
        repo_root: escape(repo.root().as_os_str().as_encoded_bytes()),
        workspace: repo.workspace_name().to_owned(),
        working_copy_id: wc_id,
        working_copy_prefix: wc_prefix,
        parent: parent_rev.as_ref().map(revision_full),
        parent_prefix: parent_rev.as_ref().map(revision_prefix),
        git_colocated,
    };

    let agent = if enabled.contains(&ContextSection::Agent) {
        Some(collect_agent_section(
            repo,
            &overlay,
            &idx,
            ctx,
            args.profile.as_deref(),
            has_view_override.then_some(&wc_change.tree),
        )?)
    } else {
        None
    };

    let diffstat = if enabled.contains(&ContextSection::Diffstat) {
        let parent_tree = match parent_rev.as_ref() {
            Some(p) => Some(load_change(&overlay, p)?.tree),
            None => None,
        };
        let files = compute_tree_diffs(
            &overlay,
            parent_tree.as_ref(),
            &wc_change.tree,
            &include,
            folding,
            DiffOptions {
                context: 0,
                detail: DiffDetail::StatsOnly,
                ..DiffOptions::default()
            },
        )?;
        let mut insertions = 0usize;
        let mut deletions = 0usize;
        let mut binary_files = 0usize;
        for f in &files {
            if f.binary {
                binary_files = binary_files.saturating_add(1);
            }
            if let Some(ins) = f.insertions {
                insertions = insertions.saturating_add(ins);
            }
            if let Some(del) = f.deletions {
                deletions = deletions.saturating_add(del);
            }
        }
        Some(DiffstatSection {
            summary: DiffstatSummary {
                files_changed: files.len(),
                insertions,
                deletions,
                binary_files,
            },
            files,
        })
    } else {
        None
    };

    let branches_by_rev = index_branches_by_rev(&view);

    let branches = if enabled.contains(&ContextSection::Branches) {
        Some(collect_branches_section(
            repo,
            &overlay,
            &idx,
            &view,
            &wc_change,
            parent_rev.as_ref(),
            &branches_by_rev,
            git_colocated,
            &mut bridge,
        )?)
    } else {
        None
    };

    let log = if enabled.contains(&ContextSection::Log) {
        Some(collect_log_section(
            &overlay,
            &wc_rev,
            &branches_by_rev,
            args.log_limit,
        )?)
    } else {
        None
    };

    let workspaces = if enabled.contains(&ContextSection::Workspaces) {
        let persisted_wc_rev = if has_view_override {
            let persisted_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "context needs the init operation first",
            ))?;
            let persisted_view = load_view(repo.store(), persisted_view_id)?;
            repo.workspace_working_copy(&persisted_view)?.clone()
        } else {
            wc_rev.clone()
        };
        Some(collect_workspaces_section(
            repo,
            &overlay,
            &idx,
            &view,
            &persisted_wc_rev,
            cached_wc_rev.as_ref(),
        )?)
    } else {
        None
    };

    Ok(ContextPacket {
        identity,
        paths: display_paths,
        agent,
        status: status_report,
        diffstat,
        branches,
        log,
        workspaces,
    })
}

/// Filters all path-bearing lists in `status` to entries matching `include`,
/// respecting repository [`NameFolding`] rules.
fn filter_status_report(
    status: &mut StatusReport,
    include: &[Vec<u8>],
    folding: NameFolding,
) -> Result<(), CliError> {
    if include.is_empty() {
        return Ok(());
    }
    let all_paths: Vec<&[u8]> = status
        .changes
        .iter()
        .map(|c| c.path.as_slice())
        .chain(status.conflicts.iter().map(|c| c.path.as_slice()))
        .chain(status.unmaterialized.iter().map(|u| u.path.as_slice()))
        .chain(status.pending.iter().map(|p| p.path.as_slice()))
        .chain(status.too_large.iter().map(|t| t.path.as_slice()))
        .chain(status.portability.iter().map(|p| p.path.as_slice()))
        .collect();

    let mut resolved = Vec::with_capacity(include.len());
    for filter in include {
        if let Some(prefix) = resolve_path_filter(all_paths.iter().copied(), filter, folding)? {
            resolved.push(prefix);
        }
    }

    let matches = |path: &[u8]| -> bool {
        resolved
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix, NameFolding::default()))
    };

    status.changes.retain(|c| matches(&c.path));
    status.conflicts.retain(|c| matches(&c.path));
    status.unmaterialized.retain(|u| matches(&u.path));
    status.pending.retain(|p| matches(&p.path));
    status.too_large.retain(|t| matches(&t.path));
    status.portability.retain(|p| matches(&p.path));
    Ok(())
}
