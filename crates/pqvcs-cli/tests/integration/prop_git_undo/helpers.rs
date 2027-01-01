//! In-process Git commit writer and metadata-first `.ord/objects` inventory
//! helpers for `prop_git_undo`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use pqvcs_cli::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::git::write_loose_commit;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ObjectMeta {
    len: u64,
    modified: Option<SystemTime>,
}

pub(super) fn object_inventory(root: &Path) -> BTreeMap<String, ObjectMeta> {
    let objects = root.join(".ord").join("objects");
    let mut out = BTreeMap::new();
    if objects.exists() {
        collect_object_meta(&objects, &objects, &mut out);
    }
    out
}

fn collect_object_meta(dir: &Path, root: &Path, out: &mut BTreeMap<String, ObjectMeta>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_object_meta(&path, root, out);
        } else {
            let meta = entry.metadata().unwrap();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.insert(
                rel,
                ObjectMeta {
                    len: meta.len(),
                    modified: meta.modified().ok(),
                },
            );
        }
    }
}

fn parse_loose_object_id(rel: &str) -> Option<ObjectId> {
    let mut parts = rel.split(['/', '\\']);
    let alg = match parts.next()? {
        "sha384" => HashAlgorithm::Sha384,
        "sha512" => HashAlgorithm::Sha512,
        _ => return None,
    };
    let prefix = parts.next()?;
    let rest = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let hex_digest = format!("{prefix}{rest}");
    let bytes = hex::decode(hex_digest).ok()?;
    ObjectId::from_digest(alg, &bytes).ok()
}

pub(super) fn assert_objects_preserved(
    before: &BTreeMap<String, ObjectMeta>,
    ord: &OrdHarness,
    context: &str,
) {
    let objects_dir = ord.work().join(".ord").join("objects");
    let mut changed = Vec::new();
    for (rel, before_meta) in before {
        let path = objects_dir.join(rel);
        let after_meta = fs::metadata(&path)
            .unwrap_or_else(|err| panic!("undo removed object {rel} in {context}: {err}"));
        let same_len = after_meta.len() == before_meta.len;
        let same_mtime = after_meta.modified().ok() == before_meta.modified;
        if !(same_len && same_mtime) {
            changed.push((rel.as_str(), path, before_meta.len, after_meta.len()));
        }
    }
    if changed.is_empty() {
        return;
    }
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    for (rel, path, before_len, after_len) in changed {
        let raw = fs::read(&path)
            .unwrap_or_else(|err| panic!("read changed object {rel} in {context}: {err}"));
        assert_eq!(
            u64::try_from(raw.len()).unwrap(),
            after_len,
            "object {rel} size changed while reading in {context}"
        );
        let id = parse_loose_object_id(rel).unwrap_or_else(|| {
            panic!(
                "undo modified non-loose object {rel} (len {before_len} -> {after_len}) in {context}"
            )
        });
        repo.store().get(&id).unwrap_or_else(|err| {
            panic!(
                "undo corrupted object {rel} (len {before_len} -> {after_len}) in {context}: {err}"
            )
        });
    }
}

enum TreeNode {
    Blob(GitId),
    Dir(BTreeMap<Vec<u8>, TreeNode>),
}

fn insert_tree_path(root: &mut BTreeMap<Vec<u8>, TreeNode>, path: &str, blob_id: GitId) {
    let mut parts = path.split('/').peekable();
    let mut current = root;
    while let Some(part) = parts.next() {
        let key = part.as_bytes().to_vec();
        if parts.peek().is_some() {
            let entry = current
                .entry(key)
                .or_insert_with(|| TreeNode::Dir(BTreeMap::new()));
            let TreeNode::Dir(children) = entry else {
                panic!("file/directory conflict at {path}");
            };
            current = children;
        } else {
            current.insert(key, TreeNode::Blob(blob_id));
            return;
        }
    }
}

fn write_tree_node(writer: &LooseWriter, entries: BTreeMap<Vec<u8>, TreeNode>) -> GitId {
    let mut git_entries = Vec::with_capacity(entries.len());
    for (name, node) in entries {
        let (mode, id) = match node {
            TreeNode::Blob(id) => (0o100644, id),
            TreeNode::Dir(children) => (0o040000, write_tree_node(writer, children)),
        };
        git_entries.push(GitTreeEntry { mode, name, id });
    }
    let body = tree_body(&git_entries).expect("encode loose tree body");
    writer
        .write(GitObjectType::Tree, &body)
        .expect("stage loose tree")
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
            .and_then(|mtime| dirc::stat_fields_from_mtime(mtime, meta.len()))
            .unwrap_or_default()
    }
}

enum HeadTarget {
    Ref {
        ref_path: std::path::PathBuf,
        parent: Option<String>,
    },
    Detached(String),
}

fn resolve_head_target(git_dir: &Path) -> HeadTarget {
    let raw = fs::read_to_string(git_dir.join("HEAD")).expect("read .git/HEAD");
    let trimmed = raw.trim();
    if let Some(ref_name) = trimmed.strip_prefix("ref:") {
        let ref_name = ref_name.trim();
        let ref_path = git_dir.join(ref_name);
        let parent = fs::read_to_string(&ref_path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        HeadTarget::Ref { ref_path, parent }
    } else {
        HeadTarget::Detached(trimmed.to_owned())
    }
}

/// Stages all tracked/working files in `paths` that exist on disk and writes a
/// loose Git commit plus matching DIRC index in process.
pub(super) fn commit_working_tree_in_process(ord: &OrdHarness, paths: &[&str], message: &str) {
    let work = ord.work();
    let git_dir = work.join(".git");
    let writer = LooseWriter::new(git_dir.join("objects"), FORMAT);

    let mut root = BTreeMap::new();
    let mut dirc_entries = Vec::new();
    for &rel_path in paths {
        let full_path = work.join(rel_path);
        let Ok(bytes) = fs::read(&full_path) else {
            continue;
        };
        let meta = fs::symlink_metadata(&full_path).expect("stat committed file");
        let blob_id = writer
            .write(GitObjectType::Blob, &bytes)
            .expect("write loose blob");
        insert_tree_path(&mut root, rel_path, blob_id.clone());
        dirc_entries.push(DircEntry {
            stat: stat_fields_for_metadata(&meta),
            mode: 0o100644,
            oid: blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: rel_path.as_bytes().to_vec(),
        });
    }

    let root_tree_id = write_tree_node(&writer, root);
    let tree_hex = hex::encode(root_tree_id.bytes());
    let head = resolve_head_target(&git_dir);
    let parent = match &head {
        HeadTarget::Ref { parent, .. } => parent.as_deref(),
        HeadTarget::Detached(oid) => Some(oid.as_str()),
    };
    let commit_hex = write_loose_commit(&writer, &tree_hex, parent, message);
    writer.flush().expect("flush loose commit objects");

    match head {
        HeadTarget::Ref { ref_path, .. } => {
            if let Some(parent_dir) = ref_path.parent() {
                fs::create_dir_all(parent_dir).expect("create ref parent dir");
            }
            fs::write(ref_path, format!("{commit_hex}\n")).expect("update HEAD ref");
        }
        HeadTarget::Detached(_) => {
            fs::write(git_dir.join("HEAD"), format!("{commit_hex}\n"))
                .expect("update detached HEAD");
        }
    }

    let index_bytes =
        dirc::serialize_dirc(FORMAT, &dirc_entries).expect("serialize matching DIRC index");
    fs::write(git_dir.join("index"), index_bytes).expect("write .git/index");
}
