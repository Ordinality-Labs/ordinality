//! Inspection, listing, diff, verify, config, git, and maintenance command handlers.

pub mod bisect;
pub(crate) mod bridge_config;
pub mod bugreport;
pub mod config;
pub mod diff;
pub mod doctor;
pub mod evolog;
pub mod file;
pub mod gc;
pub mod key;
pub(crate) mod local_metadata;
pub mod log;
pub mod log_export;
pub(crate) mod log_export_html;
pub mod op;
pub(crate) mod op_restore;
pub mod orphan;
pub mod provenance;
pub(crate) mod provenance_output;
pub(crate) mod provenance_trust;
pub mod range_diff;
pub(crate) mod rev_order;
pub mod show;
pub(crate) mod sig_verify;
pub mod status;
pub mod tag;
pub mod verify;
pub mod verify_output;
pub mod verify_repair;
pub(crate) mod verify_repair_pack;
pub mod version;
pub(crate) mod wc_overlay;
pub mod who;

pub(crate) use crate::tree_path;
pub(crate) use pqvcs_cli_engine::commands::{
    agent_scope as agent, difftool, dry_run, editor, file_diff, file_search, finish_with_context,
    integrate, log_graph, mergetool, open_index_read_only, open_index_read_only_uncached,
    open_index_write, prepare, prepare_for_recovery, prepare_for_status, save_helpers as save,
    shelve_store, undo_helpers as undo, BridgeContext, RunContext,
};

/// Whether read-only stale-Git checks should run for `ctx`.
pub(crate) const fn should_check_git_stale(ctx: &RunContext) -> bool {
    !ctx.is_json() && !ctx.presentation().is_quiet()
}

/// Checks whether colocated `.git` `HEAD` or managed refs moved past the last
/// recorded `GitSyncRecord` without mutating the repo, and emits a warning
/// through `ctx`. Skips the check completely when `--json` or `-q` is active.
pub(crate) fn warn_if_git_stale(
    ctx: &RunContext,
    repo: &crate::repo::Repo,
    idx: &crate::ops::OpIndex,
) {
    if !should_check_git_stale(ctx) {
        return;
    }
    if let Some(warning) = pqvcs_cli_git::git::import::stale_git_warning(repo, idx) {
        ctx.write_warning(warning);
    }
}

/// Checks whether colocated `.git` has drifted for `ord log`, skipping
/// completely under `--ops`, `--json`, or `-q`, and sharing `.ord/git/config`
/// and the lazily loaded read-only mapping when active.
pub(crate) fn warn_if_git_stale_for_log<'a, F>(
    ctx: &RunContext,
    repo: &crate::repo::Repo,
    idx: &crate::ops::OpIndex,
    ops_mode: bool,
    load_mapping: F,
) -> Result<(), crate::error::CliError>
where
    F: FnOnce(
        pqvcs_kernel::git::ObjectFormat,
    ) -> Result<&'a crate::git::mapping::Mapping, crate::error::CliError>,
{
    if ops_mode || !should_check_git_stale(ctx) {
        return Ok(());
    }
    if let Ok(Some(bridge)) = pqvcs_cli_git::git::colocate::read_config(repo) {
        let mapping = (!idx.git_sync_entries().is_empty())
            .then(|| load_mapping(bridge.object_format))
            .transpose()?;
        if let Some(warning) =
            pqvcs_cli_git::git::import::stale_git_warning_with_bridge(repo, idx, mapping, bridge)
        {
            ctx.write_warning(warning);
        }
    }
    Ok(())
}
