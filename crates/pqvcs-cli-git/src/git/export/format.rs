//! Git commit formatting helpers for export.

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::GitId;

use super::super::config::GitConfig;

#[doc(hidden)]
pub(crate) fn replace_tree_and_parents(body: &[u8], tree: &GitId, parents: &[GitId]) -> Vec<u8> {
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

#[doc(hidden)]
pub fn git_hex(id: &GitId) -> String {
    hex::encode(id.bytes())
}

#[doc(hidden)]
pub fn identity(cfg: &GitConfig, key: KeyId) -> (Vec<u8>, Vec<u8>) {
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
