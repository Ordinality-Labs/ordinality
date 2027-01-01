//! Orchestration bridge for `ord merge --from-rehearsal <PATH> --wave <N>`.
//!
//! Keeps `pqvcs-cli-rehearse` strictly read-only (`LockMode::Read`, no keystore)
//! and `pqvcs-cli-mutate` decoupled from rehearsal parsing by composing them
//! inside `pqvcs-cli`.

#[cfg(any(test, debug_assertions))]
use pqvcs_cli_mutate::commands::merge::merge_rehearsal_wave_with_terminal_for_test;
use pqvcs_cli_mutate::commands::merge::{merge_rehearsal_wave, MergeArgs, RehearsalWaveMerge};
use pqvcs_cli_rehearse::rehearse::{load_and_verify_rehearsal_wave, VerifiedRehearsalWave};
#[cfg(any(test, debug_assertions))]
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::error::CliError;

fn resolve_rehearsal_params(
    args: &MergeArgs,
    ctx: &RunContext,
) -> Result<(std::path::PathBuf, usize), CliError> {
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
    Ok((path, wave_num))
}

/// Runs `ord merge --from-rehearsal <PATH> --wave <N>`, verifying the pinned
/// base and target wave members (or all rehearsal candidates when
/// `--strict-all-candidates` is set) against the local repository before
/// landing the wave.
pub(crate) fn merge_from_rehearsal(args: &MergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (path, wave_num) = resolve_rehearsal_params(args, ctx)?;
    let strict_all_candidates = args.strict_all_candidates;

    merge_rehearsal_wave(args, ctx, |repo, idx| {
        let verified: VerifiedRehearsalWave =
            load_and_verify_rehearsal_wave(repo, idx, &path, wave_num, strict_all_candidates)?;
        Ok(RehearsalWaveMerge {
            wave: verified.wave,
            base_rev: verified.base_rev,
            base_tree: verified.base_tree,
            member_revs: verified.member_revs,
            expected_tree: verified.expected_tree,
        })
    })
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting for `ord merge --from-rehearsal` deterministically without
/// allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
#[allow(clippy::type_complexity)]
pub fn merge_from_rehearsal_with_terminal_for_test(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    on_editor: Option<&mut dyn FnMut(&str) -> Result<String, CliError>>,
) -> Result<(), CliError> {
    let (path, wave_num) = resolve_rehearsal_params(args, ctx)?;
    let strict_all_candidates = args.strict_all_candidates;

    merge_rehearsal_wave_with_terminal_for_test(
        args,
        ctx,
        key_store,
        is_terminal,
        |repo, idx| {
            let verified: VerifiedRehearsalWave =
                load_and_verify_rehearsal_wave(repo, idx, &path, wave_num, strict_all_candidates)?;
            Ok(RehearsalWaveMerge {
                wave: verified.wave,
                base_rev: verified.base_rev,
                base_tree: verified.base_tree,
                member_revs: verified.member_revs,
                expected_tree: verified.expected_tree,
            })
        },
        on_editor,
    )
}
