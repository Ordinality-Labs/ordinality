//! Active agent run summary collection (delegation scope, remaining TTL,
//! blast-radius caps, live usage, and headroom) for `ord context`.

use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::prefs::{
    BlastRadiusBudget, AGENT_MAX_BYTES_VAR, AGENT_MAX_FILES_VAR, AGENT_MAX_LINES_VAR,
};
use pqvcs_cli_engine::blast_radius::{
    format_remaining_ttl, measure_tree_diff_blast_radius, BlastRadiusMeasurement,
};
use pqvcs_cli_engine::commands::agent_scope::delegation_scope_patterns;
use pqvcs_cli_engine::commands::integrate::load_change;
use pqvcs_cli_engine::commands::run_meta::{probe_active_run_lock, read_run_metadata};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, DelegationRecord, StoredRecord};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use super::collect::ActiveRunSummary;
use crate::commands::log::{prefix, RUN_PREFIX};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::delegation_path;
use crate::ops::OpIndex;
use crate::repo::Repo;

const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// Parses the active run ID from `ORD_AGENT_RUN` (public run ID only; never
/// reads `ORD_AGENT_KEY`).
pub(super) fn active_run_id_from_env() -> Option<[u8; 16]> {
    let raw = crate::env::var_os(AGENT_RUN_VAR)?.into_string().ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    decoded.try_into().ok()
}

fn read_delegation_record(repo: &Repo, run: &[u8; 16], named: &[u8]) -> Option<DelegationRecord> {
    let BoundedFile::Bytes(bytes) = regular_file::read_bounded_following_symlinks(
        &delegation_path(repo, run),
        MAX_DELEGATION_FILE_LEN,
    )
    .ok()?
    else {
        return None;
    };
    let signed = StoredRecord::decode(&bytes)
        .ok()?
        .to_signed::<DelegationRecord>()
        .ok()?;
    if signed.entry_id(repo.config().hash) != named {
        return None;
    }
    signed.decode_record().ok()
}

pub(super) fn collect_active_run(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    scanned_tree: Option<&ObjectId>,
) -> Result<Option<ActiveRunSummary>, CliError> {
    let Some(run16) = active_run_id_from_env() else {
        return Ok(None);
    };
    let run_id = hex::encode(run16);
    let run_id_prefix = prefix(&run_id, RUN_PREFIX).to_owned();
    let meta = read_run_metadata(repo, &run16);
    let active = probe_active_run_lock(repo, &run16).unwrap_or(false);

    let parse_env_u64 = |var: &str| {
        crate::env::var(var)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
    };
    let budget = BlastRadiusBudget {
        max_files: parse_env_u64(AGENT_MAX_FILES_VAR).or(meta.max_files),
        max_lines: parse_env_u64(AGENT_MAX_LINES_VAR).or(meta.max_lines),
        max_bytes: parse_env_u64(AGENT_MAX_BYTES_VAR).or(meta.max_bytes),
    };

    let mut workload = None;
    let mut scope = Vec::new();
    let mut deny_paths = Vec::new();
    let mut remaining_ttl = None;
    let mut remaining_ttl_ms = None;
    let mut expired = None;
    if let Some(start_op) =
        idx.ops().iter().rev().find(|op| {
            op.op_type == op_type::RUN_START && op.run.as_deref() == Some(run16.as_slice())
        })
        && let Ok(start_record) = idx.operation(start_op.position)
        && let Some(deleg_id) = start_record.delegation.as_deref()
        && let Some(deleg) = read_delegation_record(repo, &run16, deleg_id)
    {
        if !deleg.workload.is_empty() {
            workload = Some(escape(&deleg.workload));
        }
        let (allow, deny) = delegation_scope_patterns(&deleg, &repo.config().repository);
        scope = allow.iter().map(|p| escape(p)).collect();
        deny_paths = deny.iter().map(|p| escape(p)).collect();
        let now_ms = SystemClock.now();
        let rem_ms = deleg.expiry.saturating_sub(now_ms);
        remaining_ttl = Some(format_remaining_ttl(rem_ms));
        remaining_ttl_ms = Some(rem_ms);
        expired = Some(now_ms > deleg.expiry);
    }

    let usage = match (scanned_tree, idx.current_view()) {
        (Some(after_tree), Some(before_view_id)) => {
            let before_view = load_view(store, before_view_id)?;
            let before_wc = repo.workspace_working_copy(&before_view)?;
            let before_change = load_change(store, before_wc)?;
            measure_tree_diff_blast_radius(store, &before_change.tree, after_tree)?
        }
        _ => BlastRadiusMeasurement::default(),
    };
    let headroom = usage.headroom(budget);
    let exceeded = usage.exceeds(budget);

    Ok(Some(ActiveRunSummary {
        run_id,
        run_id_prefix,
        workload,
        scope,
        deny_paths,
        description: meta.description.map(|d| escape(d.as_bytes())),
        workspace: meta.workspace_name.map(|w| escape(w.as_bytes())),
        active,
        remaining_ttl,
        remaining_ttl_ms,
        expired,
        max_files: budget.max_files,
        max_lines: budget.max_lines,
        max_bytes: budget.max_bytes,
        usage,
        headroom,
        exceeded,
    }))
}
