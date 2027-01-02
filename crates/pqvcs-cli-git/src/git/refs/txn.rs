//! Unified `update-ref --stdin -z` transaction planning and `HEAD` updates.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

use pqvcs_kernel::git::{GitId, HeadState};

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{
    read_head_link, valid_head_ref_name, HeadLink, HeadUpdate, RefError, RefUpdate,
    SYMREF_TXN_VERSION,
};
use pqvcs_cli_core::helpers::os_str_from_bytes;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;

/// Returns the effective [`NameFolding`] rule for `cfg`'s ref backend.
///
/// Returns `NameFolding::default()` for `RefStorage::Reftable` so reftable
/// repositories pay zero folding overhead.
pub fn files_name_folding(cfg: &GitConfig) -> NameFolding {
    match cfg.ref_storage {
        RefStorage::Files => NameFolding {
            case: cfg.ignorecase,
            normalization: cfg.normalization,
        },
        RefStorage::Reftable => NameFolding::default(),
    }
}

/// Computes the folded comparison key for a Git ref name or component, keeping
/// ASCII-only names on a fast path without Unicode decomposition allocations.
pub fn fold_ref_key(folding: NameFolding, name: &[u8]) -> Vec<u8> {
    if name.is_ascii() {
        return if folding.case {
            name.to_ascii_uppercase()
        } else {
            name.to_vec()
        };
    }
    folding.key(name)
}

/// Writes the folded comparison key for a Git ref name or component into `out`,
/// clearing any previous contents so callers can reuse one buffer without extra
/// heap allocations on ASCII names.
pub(crate) fn fold_ref_key_into(folding: NameFolding, name: &[u8], out: &mut Vec<u8>) {
    folding.key_into(name, out);
}

pub(super) fn find_folded_ref<'a>(
    refs: &'a BTreeMap<Vec<u8>, GitId>,
    target: &[u8],
    folding: NameFolding,
) -> Option<&'a Vec<u8>> {
    let wanted = fold_ref_key(folding, target);
    refs.keys()
        .find(|name| fold_ref_key(folding, name) == wanted)
}

pub(super) fn evict_folded_ref(
    folding: NameFolding,
    folded: &mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    ref_name: &[u8],
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut raw_tag_oids: Option<&mut BTreeMap<Vec<u8>, GitId>>,
) {
    let key = fold_ref_key(folding, ref_name);
    if let Some(existing) = folded.remove(&key) {
        for old_name in existing {
            if old_name.as_slice() != ref_name {
                refs.remove(&old_name);
                if let Some(raw) = raw_tag_oids.as_deref_mut() {
                    raw.remove(&old_name);
                }
            }
        }
    }
    folded.insert(key, vec![ref_name.to_vec()]);
}

pub(super) enum HeadTxnOp<'a> {
    SymrefUpdateFromRef {
        new: &'a [u8],
        old: &'a [u8],
    },
    SymrefUpdateFromOid {
        new: &'a [u8],
        old: &'a GitId,
    },
    SymrefVerify {
        old: &'a [u8],
    },
    AlreadySymbolicVerifyPre,
    DetachedUpdate {
        new: &'a GitId,
        old: &'a GitId,
    },
    DetachedVerify {
        old: &'a GitId,
    },
    DetachFromSymbolic {
        new: &'a GitId,
        old_oid: Option<GitId>,
    },
}

pub(super) struct VerifiedHead {
    pub(super) link: HeadLink,
    pub(super) old_commit: Option<GitId>,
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
        (
            HeadState::Attached(old_name) | HeadState::Unborn(old_name),
            HeadState::Detached(new_id),
        ) => {
            if updates.iter().any(|u| u.name == *old_name) {
                None
            } else {
                Some(HeadTxnOp::DetachFromSymbolic {
                    new: new_id,
                    old_oid: None,
                })
            }
        }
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
#[doc(hidden)]
pub fn transaction_input(updates: &[RefUpdate]) -> Vec<u8> {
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
            HeadTxnOp::DetachFromSymbolic { new, old_oid } => {
                input.extend_from_slice(b"option no-deref\0update HEAD\0");
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                if let Some(old) = old_oid {
                    input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                }
                input.push(0);
            }
        }
    }
    input.extend_from_slice(b"prepare\0commit\0");
    input
}

#[doc(hidden)]
pub fn moved_error(error: &CliError) -> bool {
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
#[doc(hidden)]
pub fn head_link_matches(link: &HeadLink, state: &HeadState, folding: NameFolding) -> bool {
    match (link, state) {
        (HeadLink::Symbolic(now), HeadState::Attached(name) | HeadState::Unborn(name)) => {
            now == name
                || (folding.any() && fold_ref_key(folding, now) == fold_ref_key(folding, name))
        }
        (HeadLink::Detached(now), HeadState::Detached(id)) => now == id,
        _ => false,
    }
}

/// Batches all `update.old.is_none()` absence checks on Reftable (Git 2.46–2.51)
/// into a single `git update-ref --stdin -z` transaction using `symref-verify`
/// followed by `prepare` and `abort`.
pub(super) fn reftable_expected_absence_holds(
    git: &Git,
    updates: &[RefUpdate],
) -> Result<bool, CliError> {
    let mut input = Vec::new();
    let mut has_any = false;
    for update in updates.iter().filter(|u| u.old.is_none()) {
        if !has_any {
            input.extend_from_slice(b"start\0");
            has_any = true;
        }
        input.extend_from_slice(b"option no-deref\0symref-verify ");
        input.extend_from_slice(&update.name);
        input.extend_from_slice(b"\0\0");
    }
    if !has_any {
        return Ok(true);
    }
    input.extend_from_slice(b"prepare\0abort\0");
    let update_ref = OsStr::new("update-ref");
    let stdin = OsStr::new("--stdin");
    let nul = OsStr::new("-z");
    match git.run(&[update_ref, stdin, nul], &input) {
        Ok(_) => Ok(true),
        Err(error) if moved_error(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn update_head(
    cfg: &GitConfig,
    git: &Git,
    update: &HeadUpdate,
    verified: VerifiedHead,
    message: &str,
) -> Result<(), RefError> {
    let target = &update.new;
    if head_link_matches(&verified.link, target, NameFolding::default()) {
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
            let Some(name_os) = os_str_from_bytes(name) else {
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
            let after = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
            if head_link_matches(&after, target, NameFolding::default()) {
                Ok(())
            } else {
                Err(RefError::Moved)
            }
        }
        HeadState::Detached(id) => {
            let update_ref = OsStr::new("update-ref");
            let message_arg = OsStr::new("-m");
            let no_deref = OsStr::new("--no-deref");
            let new_hex = hex::encode(id.bytes());
            let new_os = OsStr::new(&new_hex);
            if let Some(old) = &verified.old_commit {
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
            Ok(())
        }
    }
}

pub(super) fn is_mixed_case_head(
    cfg: &GitConfig,
    git: &Git,
    head: Option<&HeadUpdate>,
) -> Result<bool, RefError> {
    if !files_name_folding(cfg).any() {
        return Ok(false);
    }
    let Some(update) = head else {
        return Ok(false);
    };
    if !matches!(update.old, HeadState::Attached(_) | HeadState::Unborn(_)) {
        return Ok(false);
    }
    let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
    Ok(!head_link_matches(
        &link,
        &update.old,
        NameFolding::default(),
    ))
}

pub(super) fn run_update_ref_stdin(git: &Git, input: &[u8], reason: &str) -> Result<(), RefError> {
    let update_ref = OsStr::new("update-ref");
    let stdin = OsStr::new("--stdin");
    let nul = OsStr::new("-z");
    let message_arg = OsStr::new("-m");
    let reason_os = OsString::from(reason);
    let result = git.run(
        &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
        input,
    );
    result.map_err(ref_error)?;
    Ok(())
}
