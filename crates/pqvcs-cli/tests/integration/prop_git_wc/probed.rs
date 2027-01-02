//! Pre-probed child commit metadata and in-process application for `prop_git_wc`.

use std::fs;
use std::path::Path;

use super::{write, DropMode};

pub(super) struct ProbedChild {
    pub(super) commit_hex: String,
    pub(super) index_bytes: Vec<u8>,
}

pub(super) struct ProbedChildren {
    pub(super) remove: ProbedChild,
    pub(super) change: ProbedChild,
}

fn child_drop_bytes(path: &str) -> Vec<u8> {
    format!("{path} child\n").into_bytes()
}

pub(super) fn write_child_drop_files(work: &Path, mode: DropMode) {
    for path in ["drop-u.txt", "drop-p.txt"] {
        match mode {
            DropMode::Remove => {
                let file = work.join(path);
                if file.exists() {
                    fs::remove_file(file).unwrap();
                }
            }
            DropMode::Change => write(work, path, &child_drop_bytes(path)),
        }
    }
}

pub(super) fn apply_child_commit(work: &Path, children: &ProbedChildren, mode: DropMode) {
    write_child_drop_files(work, mode);
    let child = match mode {
        DropMode::Remove => &children.remove,
        DropMode::Change => &children.change,
    };
    fs::write(work.join(".git/index"), &child.index_bytes).unwrap();
    fs::write(
        work.join(".git/refs/heads/main"),
        format!("{}\n", child.commit_hex),
    )
    .unwrap();
}

fn encode_child(out: &mut Vec<u8>, child: &ProbedChild) {
    let commit = child.commit_hex.as_bytes();
    out.extend_from_slice(&u32::try_from(commit.len()).unwrap().to_le_bytes());
    out.extend_from_slice(commit);
    out.extend_from_slice(
        &u32::try_from(child.index_bytes.len())
            .unwrap()
            .to_le_bytes(),
    );
    out.extend_from_slice(&child.index_bytes);
}

fn decode_bytes<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let (len_raw, rest) = bytes.split_at(4);
    let len = usize::try_from(u32::from_le_bytes(len_raw.try_into().unwrap())).unwrap();
    let (slice, rest) = rest.split_at(len);
    *bytes = rest;
    slice
}

fn decode_child(bytes: &mut &[u8]) -> ProbedChild {
    let commit_hex = String::from_utf8(decode_bytes(bytes).to_vec()).unwrap();
    let index_bytes = decode_bytes(bytes).to_vec();
    ProbedChild {
        commit_hex,
        index_bytes,
    }
}

pub(super) fn encode_probed_children(children: &ProbedChildren) -> Vec<u8> {
    let mut out = Vec::new();
    encode_child(&mut out, &children.remove);
    encode_child(&mut out, &children.change);
    out
}

pub(super) fn decode_probed_children(mut bytes: &[u8]) -> ProbedChildren {
    let remove = decode_child(&mut bytes);
    let change = decode_child(&mut bytes);
    assert!(bytes.is_empty(), "trailing bytes in probed child metadata");
    ProbedChildren { remove, change }
}

/// Temporarily references the probed child commits so `git repack -a -d -q`
/// packs their objects alongside the base commit and deletes all loose object
/// fanout directories.
pub(super) fn repack_with_probed_children(
    work: &Path,
    remove_hex: &str,
    change_hex: &str,
    run_git: impl FnOnce(&Path, &[&str]),
) {
    let tmp_refs_dir = work.join(".git/refs/tmp-probe");
    fs::create_dir_all(&tmp_refs_dir).unwrap();
    fs::write(tmp_refs_dir.join("remove"), format!("{remove_hex}\n")).unwrap();
    fs::write(tmp_refs_dir.join("change"), format!("{change_hex}\n")).unwrap();
    run_git(work, &["repack", "-a", "-d", "-q"]);
    fs::remove_dir_all(&tmp_refs_dir).unwrap();
}
