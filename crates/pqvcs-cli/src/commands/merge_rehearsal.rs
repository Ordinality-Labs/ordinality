//! Orchestration bridge for `ord merge --from-rehearsal <PATH> --wave <N>`.
//!
//! Keeps `pqvcs-cli-rehearse` strictly read-only (`LockMode::Read`, no keystore)
//! and `pqvcs-cli-mutate` decoupled from rehearsal parsing by composing them
//! inside `pqvcs-cli`.

use pqvcs_cli_mutate::commands::merge::{merge_rehearsal_wave, MergeArgs, RehearsalWaveMerge};
use pqvcs_cli_rehearse::rehearse::{load_and_verify_rehearsal_wave, VerifiedRehearsalWave};

use super::RunContext;
use crate::error::CliError;

/// Runs `ord merge --from-rehearsal <PATH> --wave <N>`, re-verifying all pinned
/// rehearsal digests against the local repository before landing the wave.
pub(crate) fn merge_from_rehearsal(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let raw_path = args.from_rehearsal.as_deref().ok_or_else(|| {
        CliError::Rehearse("merge --from-rehearsal requires a rehearsal file path".to_owned())
    })?;
    let wave_num = args.wave.ok_or_else(|| {
        CliError::Rehearse("merge --from-rehearsal requires --wave <N>".to_owned())
    })?;
    let path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        ctx.external_dir().join(raw_path)
    };

    merge_rehearsal_wave(args, ctx, |repo, idx| {
        let verified: VerifiedRehearsalWave =
            load_and_verify_rehearsal_wave(repo, idx, &path, wave_num)?;
        Ok(RehearsalWaveMerge {
            wave: verified.wave,
            base_rev: verified.base_rev,
            base_tree: verified.base_tree,
            member_revs: verified.member_revs,
            expected_tree: verified.expected_tree,
        })
    })
}
