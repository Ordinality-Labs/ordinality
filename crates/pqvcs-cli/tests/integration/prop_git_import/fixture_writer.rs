use std::collections::{BTreeMap, HashMap};
use std::fs;

use pqvcs_cli::git::index::dirc::{serialize_dirc, DircEntry, StatFields};
use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli_test_support::git::{
    git_ok, read_loose_object_meta_in_process, read_loose_object_types_and_meta_in_process,
    read_loose_object_types_in_process, read_refs_in_process_or_git, LooseObjectMeta,
};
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

pub(super) fn write_build_tree(
    writer: &LooseWriter,
    node: &BuildTreeNode,
    written: &mut HashMap<String, (String, Vec<u8>)>,
) -> (GitId, Vec<u8>) {
    let mut entries = node.entries.clone();
    for (dir_name, child) in &node.dirs {
        let (child_id, _) = write_build_tree(writer, child, written);
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name: dir_name.clone(),
            id: child_id,
        });
    }
    let body = tree_body(&entries).unwrap();
    let id = writer.write(GitObjectType::Tree, &body).unwrap();
    written.insert(hex_id(&id), ("tree".to_owned(), body.clone()));
    (id, body)
}

pub(super) fn write_raw_commit(
    writer: &LooseWriter,
    tree_hex: &str,
    parents: &[String],
    timestamp: u64,
    message: &str,
    written: &mut HashMap<String, (String, Vec<u8>)>,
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
    let hex = hex_id(&id);
    written.insert(hex.clone(), ("commit".to_owned(), body.into_bytes()));
    hex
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

pub(super) fn is_regular_inline_tree(tree: &BTreeMap<String, TreeEntry>) -> bool {
    tree.values().all(|entry| {
        matches!(
            entry,
            TreeEntry::Inline {
                mode: "100644" | "100755",
                ..
            }
        )
    })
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
        let TreeEntry::Inline { mode, data } = entry else {
            unreachable!("regular-file checkout only handles inline 100644/100755 entries");
        };
        let dirc_mode = match *mode {
            "100644" => 0o100644,
            "100755" => 0o100755,
            other => unreachable!("unexpected regular-file mode {other}"),
        };
        let full_path = work.join(rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full_path, data).unwrap();
        #[cfg(unix)]
        if dirc_mode == 0o100755 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&full_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let meta = fs::symlink_metadata(&full_path).unwrap();
        let blob_id = git_object_id(FORMAT, GitObjectType::Blob, data);
        dirc_entries.push(DircEntry {
            stat: stat_fields_for_metadata(&meta),
            mode: dirc_mode,
            oid: blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: rel_path.as_bytes().to_vec(),
        });
    }
    let index_bytes = serialize_dirc(FORMAT, &dirc_entries).expect("serialize DIRC v2 index");
    fs::write(work.join(".git/index"), index_bytes).unwrap();
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Freeze {
    pub(super) objects: BTreeMap<String, String>,
    pub(super) refs: BTreeMap<String, String>,
    pub(super) head: String,
}

fn object_catalog_git(ord: &OrdHarness) -> BTreeMap<String, String> {
    let out = git_ok(
        ord,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objecttype) %(objectname)",
        ],
    );
    String::from_utf8(out)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(kind, id)| (id.to_owned(), kind.to_owned()))
        })
        .collect()
}

fn object_catalog(ord: &OrdHarness) -> BTreeMap<String, String> {
    if let Some(objects) = read_loose_object_types_in_process(&ord.work().join(".git")) {
        return objects;
    }
    object_catalog_git(ord)
}

fn freeze_refs_and_head(ord: &OrdHarness) -> (BTreeMap<String, String>, String) {
    let refs = read_refs_in_process_or_git(ord);
    let head = fs::read_to_string(ord.work().join(".git/HEAD"))
        .unwrap()
        .trim_end()
        .to_owned();
    (refs, head)
}

pub(super) fn freeze_with_loose_meta(
    ord: &OrdHarness,
) -> (Freeze, Option<BTreeMap<String, LooseObjectMeta>>) {
    let (refs, head) = freeze_refs_and_head(ord);
    if let Some((objects, meta)) =
        read_loose_object_types_and_meta_in_process(&ord.work().join(".git"))
    {
        return (
            Freeze {
                objects,
                refs,
                head,
            },
            Some(meta),
        );
    }
    (
        Freeze {
            objects: object_catalog_git(ord),
            refs,
            head,
        },
        None,
    )
}

pub(super) fn freeze_reusing_unchanged(
    ord: &OrdHarness,
    previous_objects: &BTreeMap<String, String>,
    previous_meta: Option<&BTreeMap<String, LooseObjectMeta>>,
) -> Freeze {
    let (refs, head) = freeze_refs_and_head(ord);
    let objects = match previous_meta {
        Some(prev)
            if read_loose_object_meta_in_process(&ord.work().join(".git"))
                .as_ref()
                .is_some_and(|curr| curr == prev) =>
        {
            previous_objects.clone()
        }
        _ => object_catalog(ord),
    };
    Freeze {
        objects,
        refs,
        head,
    }
}

pub(super) fn freeze_with_objects(
    ord: &OrdHarness,
    template_objects: &HashMap<String, (String, Vec<u8>)>,
    written_objects: HashMap<String, (String, Vec<u8>)>,
) -> (Freeze, HashMap<String, (String, Vec<u8>)>) {
    let (refs, head) = freeze_refs_and_head(ord);
    let mut full_objects = HashMap::with_capacity(template_objects.len() + written_objects.len());
    for (id, obj) in template_objects {
        full_objects.insert(id.clone(), obj.clone());
    }
    full_objects.extend(written_objects);
    let objects = full_objects
        .iter()
        .map(|(id, (kind, _))| (id.clone(), kind.clone()))
        .collect();
    (
        Freeze {
            objects,
            refs,
            head,
        },
        full_objects,
    )
}

pub(super) fn resolve_head(freeze: &Freeze) -> String {
    if let Some(name) = freeze.head.strip_prefix("ref: ") {
        freeze
            .refs
            .get(name)
            .unwrap_or_else(|| panic!("HEAD points to unborn ref {name}"))
            .clone()
    } else {
        freeze.head.clone()
    }
}
