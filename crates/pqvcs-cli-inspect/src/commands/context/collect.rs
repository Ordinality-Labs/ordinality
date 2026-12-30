//! Read-only data collection for `ord context`.
//!
//! Operates strictly under an already-acquired [`crate::repo::LockMode::Read`]
//! lock without taking snapshots, writing `.ord/` or `.git/`, or touching
//! signing keys or `ORD_AGENT_KEY`.

use std::path::PathBuf;

use pqvcs_cli_engine::commands::diff_core::{
    compute_tree_diffs, DiffDetail, DiffOptions, FileDiff,
};
use pqvcs_cli_engine::commands::integrate::load_change;
use pqvcs_cli_git::git::remotes::BranchUpstream;
use pqvcs_kernel::KernelError;

use super::collect_sections::{
    collect_agent_section, collect_branches_section, collect_log_section,
    collect_workspaces_section, index_branches_by_rev,
};
use super::{ContextArgs, ContextSection};
use crate::commands::bisect::BisectState;
use crate::commands::log::{prefix, CHANGE_PREFIX};
use crate::commands::status::{
    bisect::BisectStatus, collect_status_with_store_and_view, emit_scan_warnings, revision_full,
    revision_prefix, snapshot::scan_read_only, StatusReport,
};
use crate::commands::{open_index_read_only, RunContext};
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
    pub(crate) scope: Vec<String>,
    pub(crate) deny_paths: Vec<String>,
    pub(crate) profiles: Vec<String>,
}

pub(crate) struct AgentSection {
    pub(crate) active_run: Option<ActiveRunSummary>,
    pub(crate) policy: AgentPolicySummary,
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
    let idx = open_index_read_only(repo)?;
    let bisect = BisectState::load(repo)?
        .as_ref()
        .map(BisectStatus::from_state);
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);

    // Always reuse the read-only scan pipeline when status or diffstat is enabled,
    // or to obtain the current view/working copy consistently under one read lock.
    let need_scan =
        enabled.contains(&ContextSection::Status) || enabled.contains(&ContextSection::Diffstat);
    let (view, wc_rev, wc_change, status_report) = if need_scan {
        let (view_override, report, mut bridge) =
            scan_read_only(repo, &idx, &overlay, bisect.as_ref())?;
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
        emit_scan_warnings(&report, ctx.is_json(), ctx, &mut warnings);
        let status_report = if enabled.contains(&ContextSection::Status) {
            Some(collect_status_with_store_and_view(
                repo,
                &overlay,
                &idx,
                view_override,
                bisect,
                &report,
                &mut bridge,
                warnings,
            )?)
        } else {
            None
        };
        (effective_view, wc_rev, wc_change, status_report)
    } else {
        let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
            "context needs the init operation first",
        ))?;
        let effective_view = load_view(repo.store(), view_id)?;
        let wc_rev = repo.workspace_working_copy(&effective_view)?.clone();
        let wc_change = load_change(repo.store(), &wc_rev)?;
        (effective_view, wc_rev, wc_change, None)
    };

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
        git_colocated: crate::git::colocate::is_colocated(repo),
    };

    let agent = if enabled.contains(&ContextSection::Agent) {
        Some(collect_agent_section(repo, &idx, args.profile.as_deref())?)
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
            &[],
            repo.config().name_folding(),
            DiffOptions {
                context: 0,
                detail: DiffDetail::StatsOnly,
                word_diff: false,
                find_renames: None,
                find_copies: None,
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
            parent_rev.as_ref(),
            &branches_by_rev,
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
        let persisted_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
            "context needs the init operation first",
        ))?;
        let persisted_view = load_view(repo.store(), persisted_view_id)?;
        let persisted_wc_rev = repo.workspace_working_copy(&persisted_view)?.clone();
        Some(collect_workspaces_section(
            repo,
            &overlay,
            &idx,
            &view,
            &persisted_wc_rev,
        )?)
    } else {
        None
    };

    Ok(ContextPacket {
        identity,
        agent,
        status: status_report,
        diffstat,
        branches,
        log,
        workspaces,
    })
}
