//! Read-only workspace and orphan-work diagnostics (`ord workspace doctor`).
//!
//! Strictly read-only: opens the repository with [`LockMode::Read`], uses
//! [`ScanOverlayStore`] so working-copy scans never write objects or update
//! `wc-state`, and uses non-blocking `try_lock()` probes on existing lock
//! files without creating or modifying any files.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore as _;
use pqvcs_kernel::KernelError;

use super::doctor_helpers::{
    collect_dead_agent_runs, collect_published_revisions, has_unpublished_work, path_to_display,
    probe_lock_file, quote_arg, short_prefix, summarize_status,
};
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use pqvcs_cli_core::workspace::{
    detect_foreign_path, discover_workspaces, workspace_branch_name, workspace_lock_path,
    workspace_state_dir, DiscoveredWorkspace, ForeignPathDiagnosis, RecoveryJournal,
    WorkspaceHandle, WorkspaceLink, WorkspaceState, MAX_WORKSPACE_LINK_BYTES, RECOVERY_DIR,
    RECOVERY_JOURNAL_SCHEMA, WORKSPACE_LINK_FILE,
};

/// Schema identifier for the `ord workspace doctor --json` payload inside
/// `ordinality.cli.v1`.
pub(super) const ORPHAN_REPORT_SCHEMA: &str = "pqvcs/orphan-report/v1";

/// Severity of a diagnostic finding in [`OrphanReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Severity {
    /// Potential issue or unexported work that the user should review.
    Warning,
    /// Structural error, damaged file, or blocked recovery state.
    Error,
}

impl Severity {
    /// Stable lowercase JSON/text label.
    #[must_use]
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// One diagnostic finding reported by `ord workspace doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DoctorFinding {
    /// Machine-readable orphan/diagnostic class.
    pub(super) kind: String,
    /// `"warning"` or `"error"`.
    pub(super) severity: Severity,
    /// Owning workspace name (`"primary"` or linked workspace name, or `None`
    /// if the state file itself is unreadable).
    pub(super) workspace_name: Option<String>,
    /// Owning workspace ID hex (`"primary"` or 32-hex ID, or dir name if damaged).
    pub(super) workspace_id: Option<String>,
    /// Human-readable description of what happened.
    pub(super) summary: String,
    /// What data or state was kept/preserved.
    pub(super) preserved: String,
    /// Exact recovery command the user can run.
    pub(super) recovery_command: String,
    /// Optional relevant path (escaped when displayed).
    pub(super) path: Option<String>,
}

/// Health summary for one workspace entry in [`OrphanReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkspaceDoctorSummary {
    /// `"primary"` or 32-hex ID (or directory name if damaged).
    pub(super) id: String,
    /// Workspace name (or directory name if damaged).
    pub(super) name: String,
    /// `"primary"` or `"linked"`.
    pub(super) role: String,
    /// Recorded root path.
    pub(super) root: String,
    /// Owner string (`None` for primary or damaged).
    pub(super) owner: Option<String>,
    /// Integration target (`None` for primary or damaged).
    pub(super) integration_target: Option<String>,
    /// Current revision hex if known.
    pub(super) revision: Option<String>,
    /// `"ok"`, `"warning"`, or `"error"`.
    pub(super) status: String,
}

/// Full read-only report emitted by `ord workspace doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OrphanReport {
    /// Always [`ORPHAN_REPORT_SCHEMA`].
    pub(super) schema: &'static str,
    /// Shared repository root path.
    pub(super) primary_root: String,
    /// Inspected workspaces (primary first, then linked sorted by name/id).
    pub(super) workspaces: Vec<WorkspaceDoctorSummary>,
    /// All findings detected across primary and linked workspaces.
    pub(super) findings: Vec<DoctorFinding>,
}

impl OrphanReport {
    /// Returns `true` when any finding has [`Severity::Error`].
    #[must_use]
    pub(super) fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Severity::Error)
    }
}

/// Runs the strictly read-only doctor inspection across the primary workspace
/// and all linked workspaces registered under `<shared>/.ord/workspaces/`.
pub(super) fn run_doctor(repo: &Repo, idx: &OpIndex) -> Result<OrphanReport, CliError> {
    let mut findings = Vec::new();
    let mut workspaces = Vec::new();

    let view = match idx.current_view() {
        Some(id) => Some(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?),
        None => None,
    };

    let primary_root = repo.primary_root().to_path_buf();
    let primary_root_str = path_to_display(&primary_root);
    let primary_rev = view.as_ref().map(|v| v.working_copy.clone());

    // 1. Primary workspace diagnostics.
    let mut primary_findings = Vec::new();
    diagnose_primary(
        repo,
        idx,
        view.as_ref(),
        &primary_root,
        &mut primary_findings,
    )?;

    // 2. Shared repo-level diagnostics (Git export pending, parked branches,
    //    recovery journals, shared lock probe).
    diagnose_shared(repo, view.as_ref(), &primary_root, &mut primary_findings)?;

    // 3. Dead agent runs across primary and linked workspaces.
    let dead_runs = collect_dead_agent_runs(repo, idx)?;

    // 4. Discover all linked workspaces under `<shared>/.ord/workspaces/`.
    let discovered = discover_workspaces(repo.dir())?;
    let mut valid_states: Vec<WorkspaceState> = Vec::new();
    let mut damaged_entries: Vec<(String, PathBuf, String)> = Vec::new();
    for entry in discovered {
        match entry {
            DiscoveredWorkspace::Valid(state) => valid_states.push(state),
            DiscoveredWorkspace::Damaged {
                dir_name,
                state_path,
                error,
            } => damaged_entries.push((dir_name, state_path, error)),
        }
    }
    valid_states.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    // Compute published/shared reachable revisions once so unpublished-revision
    // detection is accurate and fast.
    let exported_revs = collect_published_revisions(repo, view.as_ref())?;

    // Attribute dead agent runs to primary vs linked workspaces.
    let mut linked_dead_runs: Vec<(String, String)> = Vec::new();
    for (run_id, ws_marker) in dead_runs {
        let short_run = short_prefix(&run_id, 12);
        match ws_marker.as_deref() {
            None | Some("primary") => {
                primary_findings.push(DoctorFinding {
                    kind: "dead_agent_run".to_owned(),
                    severity: Severity::Warning,
                    workspace_name: Some("primary".to_owned()),
                    workspace_id: Some("primary".to_owned()),
                    summary: format!("dead agent run {short_run} in primary workspace"),
                    preserved: "run delegation and recorded operations remain in .ord/oplog"
                        .to_owned(),
                    recovery_command: format!("ord agent close {short_run}"),
                    path: None,
                });
            }
            Some(ws_id) => {
                linked_dead_runs.push((ws_id.to_owned(), run_id));
            }
        }
    }

    let primary_status = summarize_status(&primary_findings);
    findings.extend(primary_findings);
    workspaces.push(WorkspaceDoctorSummary {
        id: "primary".to_owned(),
        name: "primary".to_owned(),
        role: "primary".to_owned(),
        root: primary_root_str.clone(),
        owner: None,
        integration_target: None,
        revision: primary_rev.as_ref().map(ObjectId::render),
        status: primary_status,
    });

    // 5. Inspect each valid linked workspace.
    for state in &valid_states {
        let mut ws_findings = Vec::new();
        let ws_id_hex = state.id.to_hex();
        let ws_rev = view.as_ref().and_then(|v| {
            v.workspace(state.name.as_bytes()).cloned().or_else(|| {
                let branch = workspace_branch_name(&state.name);
                v.branch(branch.as_bytes()).cloned()
            })
        });

        // Dead agent runs belonging to this workspace.
        for (marker_ws, run_id) in &linked_dead_runs {
            if marker_ws == &ws_id_hex {
                let short_run = short_prefix(run_id, 12);
                ws_findings.push(DoctorFinding {
                    kind: "dead_agent_run".to_owned(),
                    severity: Severity::Warning,
                    workspace_name: Some(state.name.clone()),
                    workspace_id: Some(ws_id_hex.clone()),
                    summary: format!("dead agent run {short_run} in workspace '{}'", state.name),
                    preserved: "run delegation and recorded operations remain in .ord/oplog"
                        .to_owned(),
                    recovery_command: format!(
                        "ord -C {} agent close {short_run}",
                        quote_arg(&state.root)
                    ),
                    path: None,
                });
            }
        }

        diagnose_linked_workspace(
            repo,
            idx,
            view.as_ref(),
            state,
            ws_rev.as_ref(),
            &exported_revs,
            &mut ws_findings,
        )?;

        let status = summarize_status(&ws_findings);
        findings.extend(ws_findings);
        workspaces.push(WorkspaceDoctorSummary {
            id: ws_id_hex,
            name: state.name.clone(),
            role: "linked".to_owned(),
            root: state.root.clone(),
            owner: Some(state.owner.clone()),
            integration_target: Some(state.integration_target.clone()),
            revision: ws_rev.as_ref().map(ObjectId::render),
            status,
        });
    }

    // 6. Report any damaged workspace state directories.
    for (dir_name, state_path, message) in damaged_entries {
        let path_str = path_to_display(&state_path);
        findings.push(DoctorFinding {
            kind: "damaged_state".to_owned(),
            severity: Severity::Error,
            workspace_name: None,
            workspace_id: Some(dir_name.clone()),
            summary: format!("damaged workspace state under '{dir_name}': {message}"),
            preserved: "damaged file was left untouched on disk".to_owned(),
            recovery_command: format!(
                "inspect {} or remove the broken directory after backing up work",
                quote_arg(&path_str)
            ),
            path: Some(path_str.clone()),
        });
        workspaces.push(WorkspaceDoctorSummary {
            id: dir_name.clone(),
            name: dir_name,
            role: "linked".to_owned(),
            root: String::new(),
            owner: None,
            integration_target: None,
            revision: None,
            status: "error".to_owned(),
        });
    }

    Ok(OrphanReport {
        schema: ORPHAN_REPORT_SCHEMA,
        primary_root: primary_root_str,
        workspaces,
        findings,
    })
}

/// Checks only a specific linked workspace for orphan work (used by
/// `ord workspace forget` before refusing or rescuing).
pub(super) fn diagnose_single_workspace(
    repo: &Repo,
    idx: &OpIndex,
    state: &WorkspaceState,
) -> Result<Vec<DoctorFinding>, CliError> {
    let view = match idx.current_view() {
        Some(id) => Some(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?),
        None => None,
    };
    let ws_id_hex = state.id.to_hex();
    let ws_rev = view.as_ref().and_then(|v| {
        v.workspace(state.name.as_bytes()).cloned().or_else(|| {
            let branch = workspace_branch_name(&state.name);
            v.branch(branch.as_bytes()).cloned()
        })
    });
    let exported_revs = collect_published_revisions(repo, view.as_ref())?;
    let mut findings = Vec::new();

    for (run_id, marker) in collect_dead_agent_runs(repo, idx)? {
        if marker.as_deref() == Some(ws_id_hex.as_str()) {
            let short_run = short_prefix(&run_id, 12);
            findings.push(DoctorFinding {
                kind: "dead_agent_run".to_owned(),
                severity: Severity::Warning,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!("dead agent run {short_run} in workspace '{}'", state.name),
                preserved: "run delegation and recorded operations remain in .ord/oplog".to_owned(),
                recovery_command: format!(
                    "ord -C {} agent close {short_run}",
                    quote_arg(&state.root)
                ),
                path: None,
            });
        }
    }

    diagnose_linked_workspace(
        repo,
        idx,
        view.as_ref(),
        state,
        ws_rev.as_ref(),
        &exported_revs,
        &mut findings,
    )?;

    Ok(findings)
}

fn diagnose_primary(
    repo: &Repo,
    idx: &OpIndex,
    view: Option<&View>,
    primary_root: &Path,
    findings: &mut Vec<DoctorFinding>,
) -> Result<(), CliError> {
    // Check interrupted checkout in primary `.ord/checkout-pending`.
    let checkout_marker = repo.dir().join("checkout-pending");
    if checkout_marker.exists() {
        findings.push(DoctorFinding {
            kind: "interrupted_checkout".to_owned(),
            severity: Severity::Warning,
            workspace_name: Some("primary".to_owned()),
            workspace_id: Some("primary".to_owned()),
            summary: "interrupted checkout marker present in primary workspace".to_owned(),
            preserved: "checkout-pending marker and prior revision remain in .ord".to_owned(),
            recovery_command: "ord status".to_owned(),
            path: Some(path_to_display(&checkout_marker)),
        });
    }

    // Non-blocking lock probe on `.ord/lock` (only if we are in a linked
    // workspace; if we opened primary ourselves we already hold a shared lock).
    if repo.is_linked_workspace() {
        probe_lock_file(
            &repo.dir().join("lock"),
            "primary",
            "primary",
            "primary repository lock (.ord/lock)",
            findings,
        );
    }

    // Check unsaved files in primary workspace using ScanOverlayStore.
    if view.is_some() && primary_root.is_dir() {
        if let Ok(primary_repo) = Repo::open(primary_root, LockMode::Read) {
            let overlay = ScanOverlayStore::new(primary_repo.store(), primary_repo.config().hash);
            if let Ok(scan) = scan_revision_with_store(&primary_repo, idx, &[], &overlay) {
                if scan.changed.is_some() {
                    findings.push(DoctorFinding {
                        kind: "unsaved_files".to_owned(),
                        severity: Severity::Warning,
                        workspace_name: Some("primary".to_owned()),
                        workspace_id: Some("primary".to_owned()),
                        summary: "primary workspace has unsaved working-copy changes".to_owned(),
                        preserved: "working-copy files were left untouched (read-only scan)"
                            .to_owned(),
                        recovery_command: "ord save -m \"save primary work\"".to_owned(),
                        path: Some(path_to_display(primary_root)),
                    });
                }
            }
        }
    }

    Ok(())
}

fn diagnose_shared(
    repo: &Repo,
    view: Option<&View>,
    primary_root: &Path,
    findings: &mut Vec<DoctorFinding>,
) -> Result<(), CliError> {
    // Interrupted Git export.
    if crate::git::sync::has_pending_export(repo) {
        let marker = repo.dir().join("git").join("export-pending");
        findings.push(DoctorFinding {
            kind: "interrupted_git_export".to_owned(),
            severity: Severity::Warning,
            workspace_name: Some("primary".to_owned()),
            workspace_id: Some("primary".to_owned()),
            summary: "interrupted Git export marker present (.ord/git/export-pending)".to_owned(),
            preserved: "Ordinality operations remain durable in .ord/oplog".to_owned(),
            recovery_command: format!(
                "ord -C {} git sync",
                quote_arg(&path_to_display(primary_root))
            ),
            path: Some(path_to_display(&marker)),
        });
    }

    // Parked Git commits (`parked:*` branches in current View).
    if let Some(view) = view {
        for (name, rev) in view.branches() {
            if name.starts_with(b"parked:") {
                let name_str = escape(name);
                let rev_rendered = rev.render();
                let rev_short = short_prefix(&rev_rendered, 12);
                findings.push(DoctorFinding {
                    kind: "parked_git_commits".to_owned(),
                    severity: Severity::Warning,
                    workspace_name: Some("primary".to_owned()),
                    workspace_id: Some("primary".to_owned()),
                    summary: format!("parked Git branch '{name_str}' at revision {rev_short}"),
                    preserved: "parked commits remain reachable in Ordinality".to_owned(),
                    recovery_command: format!("ord log -r {rev_short}"),
                    path: None,
                });
            }
        }
    }

    // Interrupted recovery journals under `.ord/recovery/`.
    let recovery_dir = repo.dir().join(RECOVERY_DIR);
    if let Ok(entries) = fs::read_dir(&recovery_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let detail = match fs::read(&path) {
                Ok(bytes) => match RecoveryJournal::parse(&bytes, &path) {
                    Ok(journal) => format!(
                        "interrupted '{}' recovery journal for workspace {}",
                        journal.action,
                        journal.workspace_id.to_hex()
                    ),
                    Err(e) => format!("damaged recovery journal ({RECOVERY_JOURNAL_SCHEMA}): {e}"),
                },
                Err(e) => format!("unreadable recovery journal: {e}"),
            };
            findings.push(DoctorFinding {
                kind: "interrupted_recovery".to_owned(),
                severity: Severity::Warning,
                workspace_name: None,
                workspace_id: None,
                summary: detail,
                preserved: "recovery journal preserved on disk for safe resumption".to_owned(),
                recovery_command: "ord workspace doctor".to_owned(),
                path: Some(path_to_display(&path)),
            });
        }
    }

    Ok(())
}

fn diagnose_linked_workspace(
    repo: &Repo,
    idx: &OpIndex,
    view: Option<&View>,
    state: &WorkspaceState,
    ws_rev: Option<&ObjectId>,
    published_revs: &HashSet<ObjectId>,
    findings: &mut Vec<DoctorFinding>,
) -> Result<(), CliError> {
    let ws_id_hex = state.id.to_hex();
    let ws_dir = workspace_state_dir(repo.dir(), state.id);

    // 1. Interrupted checkout in `<shared>/.ord/workspaces/<id>/checkout-pending`.
    let checkout_marker = ws_dir.join("checkout-pending");
    if checkout_marker.exists() {
        findings.push(DoctorFinding {
            kind: "interrupted_checkout".to_owned(),
            severity: Severity::Warning,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!(
                "interrupted checkout marker present in workspace '{}'",
                state.name
            ),
            preserved: "checkout-pending marker and previous revision remain in .ord".to_owned(),
            recovery_command: format!("ord -C {} status", quote_arg(&state.root)),
            path: Some(path_to_display(&checkout_marker)),
        });
    }

    // 2. Non-blocking lock probe on `<shared>/.ord/workspaces/<id>/lock`.
    let lock_path = workspace_lock_path(repo.dir(), state.id);
    let is_current_ws = repo
        .workspace()
        .is_some_and(|handle: &WorkspaceHandle| handle.id == state.id);
    if !is_current_ws {
        probe_lock_file(
            &lock_path,
            &state.name,
            &ws_id_hex,
            &format!("workspace '{}' lock", state.name),
            findings,
        );
    }

    // 3. Unpublished revisions reachable only from `workspace:<name>`.
    if let Some(tip) = ws_rev {
        if has_unpublished_work(repo, tip, published_revs)? {
            let tip_rendered = tip.render();
            let short = short_prefix(&tip_rendered, 12);
            findings.push(DoctorFinding {
                kind: "unpublished_revisions".to_owned(),
                severity: Severity::Warning,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!(
                    "workspace '{}' has unpublished revision {short} not reachable from primary or exported branches",
                    state.name
                ),
                preserved: "revisions remain stored in .ord/objects under branch workspace:<name>"
                    .to_owned(),
                recovery_command: format!("ord -C {} log -r {short}", quote_arg(&state.root)),
                path: None,
            });
        }
    }

    // 4. Foreign WSL/Windows path diagnosis (never rewrite automatically).
    if let Some(diag) = detect_foreign_path(&state.root) {
        let diag: ForeignPathDiagnosis = diag;
        findings.push(DoctorFinding {
            kind: "foreign_path".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!("workspace '{}': {}", state.name, diag.reason),
            preserved: "workspace state and revisions remain intact in .ord".to_owned(),
            recovery_command: format!(
                "ord workspace relink {} {}",
                quote_arg(&state.name),
                quote_arg(&diag.mapped_path)
            ),
            path: Some(state.root.clone()),
        });
        return Ok(());
    }

    // 5. Path existence, symlink, link integrity, and chain checks.
    let root_path = PathBuf::from(&state.root);
    let root_meta = match fs::symlink_metadata(&root_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            findings.push(DoctorFinding {
                kind: "missing_root".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!(
                    "workspace '{}' root directory does not exist at {}",
                    state.name, state.root
                ),
                preserved: "workspace history and metadata remain in .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} <new-path> (or ord workspace forget {})",
                    quote_arg(&state.name),
                    quote_arg(&state.name)
                ),
                path: Some(state.root.clone()),
            });
            return Ok(());
        }
        Err(e) => {
            findings.push(DoctorFinding {
                kind: "missing_root".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!("workspace '{}' root is unreadable: {e}", state.name),
                preserved: "workspace history and metadata remain in .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} <new-path>",
                    quote_arg(&state.name)
                ),
                path: Some(state.root.clone()),
            });
            return Ok(());
        }
    };

    if root_meta.file_type().is_symlink() {
        findings.push(DoctorFinding {
            kind: "symlink_path".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!("workspace '{}' root is a symbolic link", state.name),
            preserved: "workspace history remains intact in .ord".to_owned(),
            recovery_command: format!(
                "ord workspace relink {} <real-path>",
                quote_arg(&state.name)
            ),
            path: Some(state.root.clone()),
        });
        return Ok(());
    }

    let local_ord = root_path.join(".ord");
    let link_path = local_ord.join(WORKSPACE_LINK_FILE);

    if let Ok(m) = fs::symlink_metadata(&local_ord) {
        if m.file_type().is_symlink() {
            findings.push(DoctorFinding {
                kind: "symlink_path".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!(
                    "workspace '{}' .ord directory is a symbolic link",
                    state.name
                ),
                preserved: "workspace history remains intact in shared .ord".to_owned(),
                recovery_command: format!(
                    "remove the symlink and run: ord workspace relink {} {}",
                    quote_arg(&state.name),
                    quote_arg(&state.root)
                ),
                path: Some(path_to_display(&local_ord)),
            });
            return Ok(());
        }
    }

    let link_meta = match fs::symlink_metadata(&link_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            findings.push(DoctorFinding {
                kind: "moved_or_mismatched_link".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!(
                    "workspace '{}' is missing .ord/workspace-link at {}",
                    state.name, state.root
                ),
                preserved: "workspace history remains intact in shared .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} {}",
                    quote_arg(&state.name),
                    quote_arg(&state.root)
                ),
                path: Some(path_to_display(&link_path)),
            });
            return Ok(());
        }
        Err(e) => {
            findings.push(DoctorFinding {
                kind: "damaged_state".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!("cannot inspect workspace-link for '{}': {e}", state.name),
                preserved: "workspace history remains intact in shared .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} {}",
                    quote_arg(&state.name),
                    quote_arg(&state.root)
                ),
                path: Some(path_to_display(&link_path)),
            });
            return Ok(());
        }
    };

    if link_meta.file_type().is_symlink() {
        findings.push(DoctorFinding {
            kind: "symlink_path".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!(
                "workspace '{}' .ord/workspace-link is a symbolic link",
                state.name
            ),
            preserved: "workspace history remains intact in shared .ord".to_owned(),
            recovery_command: format!(
                "remove the symlink and run: ord workspace relink {} {}",
                quote_arg(&state.name),
                quote_arg(&state.root)
            ),
            path: Some(path_to_display(&link_path)),
        });
        return Ok(());
    }

    if link_meta.len() > MAX_WORKSPACE_LINK_BYTES as u64 {
        findings.push(DoctorFinding {
            kind: "damaged_state".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!(
                "workspace '{}' .ord/workspace-link exceeds 4 KiB limit",
                state.name
            ),
            preserved: "workspace history remains intact in shared .ord".to_owned(),
            recovery_command: format!(
                "ord workspace relink {} {}",
                quote_arg(&state.name),
                quote_arg(&state.root)
            ),
            path: Some(path_to_display(&link_path)),
        });
        return Ok(());
    }

    let link_bytes = match fs::read(&link_path) {
        Ok(b) => b,
        Err(e) => {
            findings.push(DoctorFinding {
                kind: "damaged_state".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!("cannot read workspace-link for '{}': {e}", state.name),
                preserved: "workspace history remains intact in shared .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} {}",
                    quote_arg(&state.name),
                    quote_arg(&state.root)
                ),
                path: Some(path_to_display(&link_path)),
            });
            return Ok(());
        }
    };

    let link = match WorkspaceLink::parse(&link_bytes, &link_path) {
        Ok(l) => l,
        Err(e) => {
            findings.push(DoctorFinding {
                kind: "damaged_state".to_owned(),
                severity: Severity::Error,
                workspace_name: Some(state.name.clone()),
                workspace_id: Some(ws_id_hex.clone()),
                summary: format!("damaged workspace-link for '{}': {e}", state.name),
                preserved: "workspace history remains intact in shared .ord".to_owned(),
                recovery_command: format!(
                    "ord workspace relink {} {}",
                    quote_arg(&state.name),
                    quote_arg(&state.root)
                ),
                path: Some(path_to_display(&link_path)),
            });
            return Ok(());
        }
    };

    // Check for chained link target.
    let target_ord = PathBuf::from(&link.shared_dir);
    if target_ord.join(WORKSPACE_LINK_FILE).exists() {
        findings.push(DoctorFinding {
            kind: "chained_link".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!(
                "workspace '{}' workspace-link points to another linked workspace (chained links are forbidden)",
                state.name
            ),
            preserved: "workspace history remains intact in shared .ord".to_owned(),
            recovery_command: format!(
                "ord workspace relink {} {}",
                quote_arg(&state.name),
                quote_arg(&state.root)
            ),
            path: Some(path_to_display(&link_path)),
        });
        return Ok(());
    }

    if link.id != state.id {
        findings.push(DoctorFinding {
            kind: "moved_or_mismatched_link".to_owned(),
            severity: Severity::Error,
            workspace_name: Some(state.name.clone()),
            workspace_id: Some(ws_id_hex.clone()),
            summary: format!(
                "workspace '{}' link ID {} does not match recorded ID {}",
                state.name,
                link.id.to_hex(),
                ws_id_hex
            ),
            preserved: "workspace history remains intact in shared .ord".to_owned(),
            recovery_command: format!(
                "ord workspace relink {} {}",
                quote_arg(&state.name),
                quote_arg(&state.root)
            ),
            path: Some(path_to_display(&link_path)),
        });
        return Ok(());
    }

    // 6. Read-only unsaved-files scan via ScanOverlayStore.
    if view.is_some() {
        if let Ok(ws_repo) = Repo::open(&root_path, LockMode::Read) {
            let overlay = ScanOverlayStore::new(ws_repo.store(), ws_repo.config().hash);
            if let Ok(scan) = scan_revision_with_store(&ws_repo, idx, &[], &overlay) {
                if scan.changed.is_some() {
                    findings.push(DoctorFinding {
                        kind: "unsaved_files".to_owned(),
                        severity: Severity::Warning,
                        workspace_name: Some(state.name.clone()),
                        workspace_id: Some(ws_id_hex.clone()),
                        summary: format!(
                            "workspace '{}' has unsaved working-copy changes",
                            state.name
                        ),
                        preserved: "working-copy files were left untouched (read-only scan)"
                            .to_owned(),
                        recovery_command: format!(
                            "ord -C {} save -m \"save {}\"",
                            quote_arg(&state.root),
                            state.name
                        ),
                        path: Some(state.root.clone()),
                    });
                }
            }
        }
    }

    Ok(())
}
