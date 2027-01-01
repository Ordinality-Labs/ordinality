//! Git ref helpers for `ord pr sync` and `ord pr merge --stack`.

use std::ffi::OsStr;

use pqvcs_cli_git::git::remotes::current_attached_branch;

use crate::error::CliError;
use crate::git::binary::Git;

/// Fetches `remote/trunk` with `--prune` and fast-forwards the local `trunk` ref when safe.
/// Must be called without holding an Ordinality repository lock.
pub(in crate::commands::pr) fn fetch_remote_trunk(
    git: &Git,
    remote: &str,
    trunk: &str,
) -> Result<Vec<String>, CliError> {
    let fetch_args = [
        OsStr::new("fetch"),
        OsStr::new("--prune"),
        OsStr::new(remote),
        OsStr::new(trunk),
    ];
    let _ = git.run(&fetch_args, b"")?;
    Ok(fast_forward_local_trunk(git, remote, trunk)
        .into_iter()
        .collect())
}

pub(super) fn fast_forward_local_trunk(git: &Git, remote: &str, trunk: &str) -> Option<String> {
    let remote_ref = format!("refs/remotes/{remote}/{trunk}");
    let local_ref = format!("refs/heads/{trunk}");
    let remote_out = match git.run(
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(remote_ref.as_str()),
        ],
        b"",
    ) {
        Ok(out) => out,
        Err(_) => {
            return Some(format!(
                "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' was not found"
            ));
        }
    };
    let Ok(remote_oid) = std::str::from_utf8(&remote_out) else {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' returned non-UTF-8 OID"
        ));
    };
    let remote_oid = remote_oid.trim();
    if remote_oid.is_empty() {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' resolved to an empty OID"
        ));
    }

    let local_oid = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(local_ref.as_str()),
            ],
            b"",
        )
        .ok()
        .and_then(|out| String::from_utf8(out).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if local_oid.as_deref() == Some(remote_oid) {
        return None;
    }

    let current = current_attached_branch(git);
    if current.as_deref() == Some(trunk) {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}' to '{remote}/{trunk}' because '{trunk}' is currently checked out"
        ));
    }

    let can_ff = local_oid.is_none()
        || git
            .run(
                &[
                    OsStr::new("merge-base"),
                    OsStr::new("--is-ancestor"),
                    OsStr::new(local_ref.as_str()),
                    OsStr::new(remote_ref.as_str()),
                ],
                b"",
            )
            .is_ok();
    if !can_ff {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': local '{trunk}' has diverged from '{remote}/{trunk}'"
        ));
    }

    if let Err(err) = git.run(
        &[
            OsStr::new("update-ref"),
            OsStr::new(local_ref.as_str()),
            OsStr::new(remote_oid),
        ],
        b"",
    ) {
        return Some(format!(
            "failed to fast-forward local trunk '{trunk}' to '{remote}/{trunk}': {err}"
        ));
    }

    None
}
