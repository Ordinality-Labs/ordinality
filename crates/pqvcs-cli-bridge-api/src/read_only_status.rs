//! Read-only colocated Git sync verification for `ord status`.

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;

use crate::{provider, BridgeContext};

/// Verifies strictly read-only (zero disk writes, zero `git` spawns) whether a
/// colocated repository is already synced with Git and needs neither import nor
/// export before the working-copy status scan.
///
/// On `Ok(true)`, seeds `ctx` with the validated `Git` handle, `GitConfig`,
/// `GitSyncRecord`, and reconstructed `GitState` so downstream read-only scan
/// and status observation reuse them without writing caches or spawning `git`.
/// Returns `Ok(false)` whenever any precondition fails or no bridge provider is
/// registered.
pub fn verify_colocated_read_only_sync(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &mut BridgeContext,
) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.verify_colocated_read_only_sync(repo, idx, ctx);
    }
    Ok(false)
}

/// Returns whether a colocated repository's remembered skip-worktree marks
/// differ from `wc_state`, reusing cached `bridge_marked` from `ctx` when
/// available. Fails closed (`Ok(true)`) if no bridge provider is registered.
pub fn colocated_marks_need_update(
    repo: &Repo,
    wc_state: &WcState,
    ctx: &BridgeContext,
) -> Result<bool, CliError> {
    if let Some(p) = provider() {
        return p.colocated_marks_need_update(repo, wc_state, ctx);
    }
    Ok(true)
}
