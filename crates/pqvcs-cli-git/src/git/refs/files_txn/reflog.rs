//! Reflog formatting and best-effort append helpers for `files_txn`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::super::super::config::GitConfig;
use super::super::loose_ref_path;

pub(super) fn should_write_reflog(common_dir: &Path, name: &[u8]) -> bool {
    if name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/remotes/")
        || name.starts_with(b"refs/notes/")
    {
        return true;
    }
    loose_ref_path(&common_dir.join("logs"), name)
        .ok()
        .is_some_and(|p| p.is_file())
}

fn sanitize_ident_field(raw: &[u8], fallback: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .filter(|&c| !matches!(c, '<' | '>' | '\n' | '\r'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn reflog_identity(cfg: &GitConfig) -> (String, String) {
    let name = cfg.name.as_deref().map_or_else(
        || "Ordinality".to_owned(),
        |n| sanitize_ident_field(n, "Ordinality"),
    );
    let email = cfg.email.as_deref().map_or_else(
        || "ordinality@localhost".to_owned(),
        |e| sanitize_ident_field(e, "ordinality@localhost"),
    );
    (name, email)
}

pub(super) fn sanitize_reflog_message(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn append_reflog_entry(
    git_dir: &Path,
    ref_name: &[u8],
    format: ObjectFormat,
    old_id: Option<&GitId>,
    new_id: Option<&GitId>,
    name: &str,
    email: &str,
    timestamp: u64,
    message: &str,
) -> io::Result<()> {
    let log_path = if ref_name == b"HEAD" {
        git_dir.join("logs").join("HEAD")
    } else {
        loose_ref_path(&git_dir.join("logs"), ref_name)
            .map_err(|_| io::Error::other("unrepresentable reflog path"))?
    };
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(&log_path).is_ok_and(|meta| meta.is_dir()) {
        fs::remove_dir(&log_path)?;
    }
    let zero_len = format.digest_len().saturating_mul(2);
    let old_hex = old_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let new_hex = new_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let line = format!("{old_hex} {new_hex} {name} <{email}> {timestamp} +0000\t{message}\n");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    file.write_all(line.as_bytes())
}
