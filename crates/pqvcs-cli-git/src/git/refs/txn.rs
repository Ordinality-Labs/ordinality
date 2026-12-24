//! Unified `update-ref --stdin -z` transaction planning and `HEAD` updates.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::git::{GitId, HeadState};

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{
    cli_git_status, exact_loose_ref_spelling, files_ignorecase, loose_ref_path, os_name,
    read_head_link, rev_parse_head, valid_head_ref_name, HeadLink, HeadUpdate, RefError, RefUpdate,
    DANGLING_SYMREF_CHECK_VERSION, SYMREF_TXN_VERSION,
};
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::CliError;

pub(super) enum HeadTxnOp<'a> {
    SymrefUpdateFromRef { new: &'a [u8], old: &'a [u8] },
    SymrefUpdateFromOid { new: &'a [u8], old: &'a GitId },
    SymrefVerify { old: &'a [u8] },
    AlreadySymbolicVerifyPre,
    DetachedUpdate { new: &'a GitId, old: &'a GitId },
    DetachedVerify { old: &'a GitId },
}

pub(super) fn plan_unified_head<'a>(
    updates: &[RefUpdate],
    head: &'a HeadUpdate,
) -> Option<HeadTxnOp<'a>> {
    match (&head.old, &head.new) {
        (
            HeadState::Attached(old_name) | HeadState::Unborn(old_name),
            HeadState::Attached(new_name) | HeadState::Unborn(new_name),
        ) => {
            let touches_old = updates.iter().any(|u| u.name == *old_name);
            if old_name == new_name {
                if touches_old {
                    Some(HeadTxnOp::AlreadySymbolicVerifyPre)
                } else {
                    Some(HeadTxnOp::SymrefVerify { old: old_name })
                }
            } else if touches_old {
                None
            } else {
                Some(HeadTxnOp::SymrefUpdateFromRef {
                    new: new_name,
                    old: old_name,
                })
            }
        }
        (
            HeadState::Detached(old_id),
            HeadState::Attached(new_name) | HeadState::Unborn(new_name),
        ) => Some(HeadTxnOp::SymrefUpdateFromOid {
            new: new_name,
            old: old_id,
        }),
        (HeadState::Detached(old_id), HeadState::Detached(new_id)) => {
            if old_id == new_id {
                Some(HeadTxnOp::DetachedVerify { old: old_id })
            } else {
                Some(HeadTxnOp::DetachedUpdate {
                    new: new_id,
                    old: old_id,
                })
            }
        }
        (HeadState::Attached(_) | HeadState::Unborn(_), HeadState::Detached(_)) => None,
    }
}

/// Returns `true` when `updates` and `head` can be applied atomically in a
/// single `git update-ref --stdin -z` transaction on this Git version.
pub(crate) fn can_unify_transaction(
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
) -> bool {
    if git.version() < SYMREF_TXN_VERSION {
        return false;
    }
    match head {
        Some(head) => plan_unified_head(updates, head).is_some(),
        None => true,
    }
}

// Every command is `no-deref`: a symbolic Managed_Ref is written or deleted by
// its own name and never redirects the write to its target.
pub(super) fn transaction_input(updates: &[RefUpdate]) -> Vec<u8> {
    transaction_input_with_head(updates, None)
}

pub(super) fn transaction_input_with_head(
    updates: &[RefUpdate],
    head_op: Option<&HeadTxnOp<'_>>,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(b"start\0");
    for update in updates {
        input.extend_from_slice(b"option no-deref\0");
        match (&update.new, &update.old) {
            (Some(new), Some(old)) => {
                input.extend_from_slice(b"update ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (Some(new), None) => {
                input.extend_from_slice(b"create ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
            }
            (None, Some(old)) => {
                input.extend_from_slice(b"delete ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (None, None) => {
                input.extend_from_slice(b"verify ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.push(0);
            }
        }
    }
    if let Some(op) = head_op {
        match op {
            HeadTxnOp::SymrefUpdateFromRef { new, old } => {
                input.extend_from_slice(b"option no-deref\0symref-update HEAD\0");
                input.extend_from_slice(new);
                input.extend_from_slice(b"\0ref\0");
                input.extend_from_slice(old);
                input.push(0);
            }
            HeadTxnOp::SymrefUpdateFromOid { new, old } => {
                input.extend_from_slice(b"option no-deref\0symref-update HEAD\0");
                input.extend_from_slice(new);
                input.extend_from_slice(b"\0oid\0");
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            HeadTxnOp::SymrefVerify { old } => {
                input.extend_from_slice(b"option no-deref\0symref-verify HEAD\0");
                input.extend_from_slice(old);
                input.push(0);
            }
            HeadTxnOp::AlreadySymbolicVerifyPre => {}
            HeadTxnOp::DetachedUpdate { new, old } => {
                input.extend_from_slice(b"option no-deref\0update HEAD\0");
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            HeadTxnOp::DetachedVerify { old } => {
                input.extend_from_slice(b"option no-deref\0verify HEAD\0");
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
        }
    }
    input.extend_from_slice(b"prepare\0commit\0");
    input
}

pub(super) fn moved_error(error: &CliError) -> bool {
    let CliError::Git { stderr, .. } = error else {
        return false;
    };
    (stderr.contains("cannot lock ref")
        && (stderr.contains("but expected")
            || stderr.contains("reference already exists")
            || stderr.contains("unable to resolve reference")
            || stderr.contains("dangling symref already exists")
            || stderr.contains("but is a regular ref")
            || stderr.contains("expected symref with target")))
        || stderr.contains("exists; cannot create")
        || stderr.contains("blocking reference")
        || (stderr.contains("verifying symref target") && stderr.contains("but expected"))
}

pub(super) fn ref_error(error: CliError) -> RefError {
    if moved_error(&error) {
        RefError::Moved
    } else {
        RefError::Cli(error)
    }
}

// Attached and unborn compare only the branch name: whether that branch
// exists is a ref value, checked by the branch transaction.
pub(super) fn head_link_matches(link: &HeadLink, state: &HeadState, ignorecase: bool) -> bool {
    match (link, state) {
        (HeadLink::Symbolic(now), HeadState::Attached(name) | HeadState::Unborn(name)) => {
            now == name || (ignorecase && fold_key(now) == fold_key(name))
        }
        (HeadLink::Detached(now), HeadState::Detached(id)) => now == id,
        _ => false,
    }
}

pub(super) fn update_head(
    cfg: &GitConfig,
    git: &Git,
    update: &HeadUpdate,
    message: &str,
) -> Result<(), RefError> {
    let ignorecase = files_ignorecase(cfg);
    let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
    if !head_link_matches(&link, &update.old, ignorecase) {
        return Err(RefError::Moved);
    }
    let target = &update.new;
    if head_link_matches(&link, target, false) {
        return Ok(());
    }
    let reason = OsString::from(message);
    let end_of_options = OsStr::new("--");
    let head = OsStr::new("HEAD");
    match target {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            if !valid_head_ref_name(name) {
                return Err(RefError::Cli(CliError::GitData(
                    "invalid Git HEAD ref name",
                )));
            }
            let Some(name_os) = os_name(name) else {
                return Err(RefError::Cli(CliError::GitData(
                    "Git HEAD ref name is not representable",
                )));
            };
            let symbolic_ref = OsStr::new("symbolic-ref");
            let message_arg = OsStr::new("-m");
            let result = git.run(
                &[
                    symbolic_ref,
                    message_arg,
                    reason.as_os_str(),
                    end_of_options,
                    head,
                    name_os,
                ],
                &[],
            );
            result.map_err(ref_error)?;
        }
        HeadState::Detached(id) => {
            let old_commit = match &link {
                HeadLink::Detached(old_id) => Some(old_id.clone()),
                HeadLink::Symbolic(_) => match rev_parse_head(git) {
                    Ok(commit) => Some(commit),
                    Err(error) if cli_git_status(&error) == Some(128) => None,
                    Err(error) => return Err(RefError::Cli(error)),
                },
            };
            let update_ref = OsStr::new("update-ref");
            let message_arg = OsStr::new("-m");
            let no_deref = OsStr::new("--no-deref");
            let new_hex = hex::encode(id.bytes());
            let new_os = OsStr::new(&new_hex);
            if let Some(old) = &old_commit {
                let old_hex = hex::encode(old.bytes());
                let old_os = OsStr::new(&old_hex);
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                        old_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            } else {
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            }
        }
    }
    let after = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
    if head_link_matches(&after, target, false) {
        Ok(())
    } else {
        Err(RefError::Moved)
    }
}

// A symbolic ref whose target is missing still has its loose file, though
// `for-each-ref` leaves it out. On case-insensitive filesystems, verify exact
// on-disk component spelling so a case-colliding loose ref does not trigger
// false `RefError::Moved` retry loops.
pub(super) fn files_ref_present(
    git_dir: &Path,
    name: &[u8],
    ignorecase: bool,
) -> Result<bool, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => Ok(false),
        Ok(_) => {
            if ignorecase {
                exact_loose_ref_spelling(git_dir, name)
            } else {
                Ok(true)
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

// Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always
// there. A direct ref is left to `update-ref`'s own existence check.
fn reftable_symbolic_ref_present(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("symbolic-ref");
    let no_recurse = OsStr::new("--no-recurse");
    let quiet = OsStr::new("-q");
    let end_of_options = OsStr::new("--");
    match git.run(&[command, no_recurse, quiet, end_of_options, name_os], &[]) {
        Ok(_) => Ok(true),
        Err(error) if cli_git_status(&error) == Some(1) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn raw_ref_present(cfg: &GitConfig, git: &Git, name: &[u8]) -> Result<bool, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => files_ref_present(git.git_dir(), name, cfg.ignorecase),
        RefStorage::Reftable => reftable_symbolic_ref_present(git, name),
    }
}

// Before Git 2.52, a no-deref `create` or zero-old `verify` passes over a
// symbolic ref whose target is missing, and `create` replaces it. So each ref
// expected to be absent is checked without following it before the batch is
// sent. Git 2.52 also checks under its ref lock; older Git leaves the window
// between this check and `prepare`.
pub(super) fn expected_absence_holds(
    updates: &[RefUpdate],
    mut present: impl FnMut(&[u8]) -> Result<bool, CliError>,
) -> Result<bool, CliError> {
    for update in updates.iter().filter(|update| update.old.is_none()) {
        if present(&update.name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn skip_absence_precheck(cfg: &GitConfig, git: &Git) -> bool {
    matches!(cfg.ref_storage, RefStorage::Reftable)
        && git.version() >= DANGLING_SYMREF_CHECK_VERSION
}
