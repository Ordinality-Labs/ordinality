use std::collections::BTreeMap;
use std::fs;

use pqvcs_cli::git::index::dirc::{serialize_dirc, DircEntry, StatFields};
use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType};

use super::{hex_id, TreeEntry, FORMAT};

#[derive(Default)]
pub(super) struct BuildTreeNode {
    entries: Vec<GitTreeEntry>,
    dirs: BTreeMap<Vec<u8>, BuildTreeNode>,
}

pub(super) fn insert_build_tree_entry(root: &mut BuildTreeNode, path: &str, mode: u64, id: GitId) {
    let mut parts = path.split('/').peekable();
    let mut node = root;
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            node = node.dirs.entry(part.as_bytes().to_vec()).or_default();
        } else {
            node.entries.push(GitTreeEntry {
                mode,
                name: part.as_bytes().to_vec(),
                id,
            });
            return;
        }
    }
}

pub(super) fn write_build_tree(writer: &LooseWriter, node: &BuildTreeNode) -> (GitId, Vec<u8>) {
    let mut entries = node.entries.clone();
    for (dir_name, child) in &node.dirs {
        let (child_id, _) = write_build_tree(writer, child);
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name: dir_name.clone(),
            id: child_id,
        });
    }
    let body = tree_body(&entries).unwrap();
    let id = writer.write(GitObjectType::Tree, &body).unwrap();
    (id, body)
}

pub(super) fn write_raw_commit(
    writer: &LooseWriter,
    tree_hex: &str,
    parents: &[String],
    timestamp: u64,
    message: &str,
) -> String {
    let mut body = format!("tree {tree_hex}\n");
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(&format!(
        "author Ord Test Author <author@ord.invalid> {timestamp} +0000\n\
         committer Ord Test Committer <committer@ord.invalid> {timestamp} +0000\n\n"
    ));
    body.push_str(message);
    let id = writer
        .write(GitObjectType::Commit, body.as_bytes())
        .unwrap();
    hex_id(&id)
}

fn stat_fields_for_metadata(meta: &fs::Metadata) -> StatFields {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        StatFields {
            ctime_sec: u32::try_from(meta.ctime()).unwrap_or(0),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mtime_sec: u32::try_from(meta.mtime()).unwrap_or(0),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            dev: meta.dev() as u32,
            ino: meta.ino() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            file_size: meta.size() as u32,
        }
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|mtime| {
                pqvcs_cli::git::index::dirc::stat_fields_from_mtime(mtime, meta.len())
            })
            .unwrap_or_default()
    }
}

pub(super) fn checkout_regular_tree_in_process(
    ord: &OrdHarness,
    tree: &BTreeMap<String, TreeEntry>,
) {
    let work = ord.work();
    for entry in fs::read_dir(&work).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == ".git" || name == ".ord" {
            continue;
        }
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    let mut dirc_entries = Vec::with_capacity(tree.len());
    for (rel_path, entry) in tree {
        let TreeEntry::Inline { data, .. } = entry else {
            unreachable!("regular-file checkout only handles inline 100644 entries");
        };
        let full_path = work.join(rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full_path, data).unwrap();
        let meta = fs::symlink_metadata(&full_path).unwrap();
        let blob_id = git_object_id(FORMAT, GitObjectType::Blob, data);
        dirc_entries.push(DircEntry {
            stat: stat_fields_for_metadata(&meta),
            mode: 0o100644,
            oid: blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: rel_path.as_bytes().to_vec(),
        });
    }
    let index_bytes = serialize_dirc(FORMAT, &dirc_entries).expect("serialize DIRC v2 index");
    fs::write(work.join(".git/index"), index_bytes).unwrap();
}
