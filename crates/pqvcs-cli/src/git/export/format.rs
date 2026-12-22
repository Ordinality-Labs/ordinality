//! Git commit formatting and loose-object path helpers for export.

use std::fs;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::GitId;

use super::super::binary::Git;
use super::super::config::GitConfig;

pub(super) fn replace_tree_and_parents(body: &[u8], tree: &GitId, parents: &[GitId]) -> Vec<u8> {
    let lines = body.split_inclusive(|&byte| byte == b'\n').skip(1);
    let mut out = format!("tree {}\n", git_hex(tree)).into_bytes();
    for parent in parents {
        out.extend_from_slice(format!("parent {}\n", git_hex(parent)).as_bytes());
    }
    for line in lines.skip_while(|line| line.starts_with(b"parent ")) {
        out.extend_from_slice(line);
    }
    out
}

pub(super) fn git_hex(id: &GitId) -> String {
    hex::encode(id.bytes())
}

/// Whether the object is present as a loose object file, without starting
/// `git cat-file`. Packed objects return false here and are read through Git.
pub(super) fn loose_object_exists(git: &Git, id: &GitId) -> bool {
    let hex = git_hex(id);
    let Some((shard, name)) = hex.split_at_checked(2) else {
        return false;
    };
    fs::metadata(git.git_dir().join("objects").join(shard).join(name)).is_ok()
}

pub(super) fn identity(cfg: &GitConfig, key: KeyId) -> (Vec<u8>, Vec<u8>) {
    let prefix: String = hex::encode(key.as_bytes()).chars().take(12).collect();
    let name = cfg
        .name
        .clone()
        .unwrap_or_else(|| format!("ord {prefix}").into_bytes());
    let email = cfg
        .email
        .clone()
        .unwrap_or_else(|| format!("{prefix}@ord.invalid").into_bytes());
    (name, email)
}
