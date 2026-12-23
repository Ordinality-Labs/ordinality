//! Git LFS pointer detection (M9 R16).
//!
//! Ord stores Git's own conversion output for a `filter=lfs` path, which is
//! the LFS pointer text. This module only recognises that text and checks
//! `.git/lfs/objects`. It never fetches, writes or deletes an LFS object.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

use super::attributes::Attributes;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

/// Git LFS pointers are at most 1024 bytes (the spec says they stay small).
const MAX_POINTER_BYTES: usize = 1024;
const VERSION_LINE: &str = "version https://git-lfs.github.com/spec/v1";

/// A parsed LFS pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    /// Lowercase hex SHA-256 of the large object.
    pub oid: String,
    /// Size of the large object in bytes.
    pub size: u64,
}

/// Parses LFS pointer text, or `None` when `bytes` is anything else.
pub fn parse_pointer(bytes: &[u8]) -> Option<Pointer> {
    if bytes.len() > MAX_POINTER_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    if lines.next()? != VERSION_LINE {
        return None;
    }
    let (mut oid, mut size) = (None, None);
    for line in lines {
        let (key, value) = line.split_once(' ')?;
        match key {
            "oid" => {
                let hex = value.strip_prefix("sha256:")?;
                if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return None;
                }
                oid = Some(hex.to_owned());
            }
            "size" => size = Some(value.parse::<u64>().ok()?),
            _ => {}
        }
    }
    Some(Pointer {
        oid: oid?,
        size: size?,
    })
}

/// shortcut: assumes the default .git/lfs storage, not lfs.storage;\n/// upgrade when a repository sets lfs.storage.\n/// Where git-lfs keeps the object for `oid` below `git_dir`.
pub fn object_path(git_dir: &Path, oid: &str) -> PathBuf {
    git_dir
        .join("lfs")
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid)
}

/// A tree path whose LFS object is absent locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingObject {
    /// Tree path of the pointer file.
    pub path: Vec<u8>,
    /// The pointer's object id and size.
    pub pointer: Pointer,
}

/// Lists pointer files in `entries` whose object is not in
/// `<git_dir>/lfs/objects`. The pointer stays in the Tree untouched.
pub fn missing_objects(
    store: &dyn ObjectStore,
    git_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<Vec<MissingObject>, CliError> {
    missing_objects_with_attributes(store, git_dir, entries, None)
}

/// Lists pointer files in `entries` whose object is not in
/// `<git_dir>/lfs/objects`, using `attrs` when available to skip non-LFS
/// repositories and non-LFS paths.
pub fn missing_objects_with_attributes(
    store: &dyn ObjectStore,
    git_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
    attrs: Option<&Attributes>,
) -> Result<Vec<MissingObject>, CliError> {
    let filter_by_attrs = match attrs {
        Some(attrs) if attrs.has_lfs_filter() => Some(attrs),
        Some(_) if !git_dir.join("lfs").exists() => return Ok(Vec::new()),
        _ => None,
    };

    let mut out = Vec::new();
    for (path, entry) in entries {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        if let Some(attrs) = filter_by_attrs {
            if attrs.for_path(path)?.filter.as_deref() != Some(b"lfs") {
                continue;
            }
        }
        // Only small blobs can be pointers; a larger or chunked file is
        // skipped after one object read, never reassembled.
        let encoded = match store.get(&entry.target) {
            Ok(encoded) if encoded.len() <= MAX_POINTER_BYTES + 256 => encoded,
            _ => continue,
        };
        let Ok(blob) = Blob::decode(&encoded) else {
            continue;
        };
        let Some(pointer) = parse_pointer(&blob.content) else {
            continue;
        };
        if !object_path(git_dir, &pointer.oid).is_file() {
            out.push(MissingObject {
                path: path.clone(),
                pointer,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;

    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::{Tree, TreeEntry};
    use pqvcs_kernel::KernelError;

    use super::*;
    use crate::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
    use pqvcs_cli_core::ops::test_support::TestDir;
    use pqvcs_cli_core::repo::Repo;

    const TEST_OID: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a dyn ObjectStore) -> Self {
            Self {
                inner,
                gets: RefCell::new(Vec::new()),
            }
        }

        fn read_count(&self) -> usize {
            self.gets.borrow().len()
        }

        fn reads_for(&self, id: &ObjectId) -> usize {
            self.gets.borrow().iter().filter(|seen| *seen == id).count()
        }
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    fn pointer_bytes() -> Vec<u8> {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{TEST_OID}\nsize 12345\n")
            .into_bytes()
    }

    fn git_config() -> GitConfig {
        GitConfig {
            autocrlf: AutoCrlf::False,
            eol: Eol::Native,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            excludes_file: None,
            attributes_file: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
            filters: BTreeMap::new(),
        }
    }

    fn put_blob(repo: &Repo, content: &[u8]) -> ObjectId {
        let blob = Blob {
            content: content.to_vec(),
        };
        repo.store().put(&blob.encode().unwrap()).unwrap()
    }

    fn attrs_with_root_gitattributes(repo: &Repo, content: Option<&[u8]>) -> Attributes {
        let mut tree_entries = Vec::new();
        if let Some(bytes) = content {
            tree_entries.push(TreeEntry {
                name: b".gitattributes".to_vec(),
                kind: EntryKind::File,
                target: put_blob(repo, bytes),
            });
        }
        let tree_id = repo
            .store()
            .put(&Tree::new(tree_entries).unwrap().encode().unwrap())
            .unwrap();
        Attributes::from_tree(repo, &tree_id, &git_config()).unwrap()
    }

    #[test]
    fn skips_all_blob_reads_without_lfs_rules_or_storage() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let attrs = attrs_with_root_gitattributes(&repo, Some(b"*.txt text\n"));
        let mut entries = BTreeMap::new();
        entries.insert(
            b"notes.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: put_blob(&repo, b"plain text"),
            },
        );
        entries.insert(
            b"orphan.bin".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: put_blob(&repo, &pointer_bytes()),
            },
        );

        let counting = CountingStore::new(repo.store());
        let missing =
            missing_objects_with_attributes(&counting, &dir.0.join(".git"), &entries, Some(&attrs))
                .unwrap();
        assert!(missing.is_empty());
        assert_eq!(counting.read_count(), 0);
    }

    #[test]
    fn reads_only_lfs_filtered_blobs_at_most_once() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let attrs = attrs_with_root_gitattributes(&repo, Some(b"*.bin filter=lfs\n*.txt text\n"));
        let lfs_ptr = put_blob(&repo, &pointer_bytes());
        let lfs_non_ptr = put_blob(&repo, b"not a pointer");
        let plain_txt = put_blob(&repo, b"hello world");

        let mut entries = BTreeMap::new();
        entries.insert(
            b"a.bin".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: lfs_ptr.clone(),
            },
        );
        entries.insert(
            b"b.bin".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: lfs_non_ptr.clone(),
            },
        );
        entries.insert(
            b"c.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: plain_txt.clone(),
            },
        );

        let counting = CountingStore::new(repo.store());
        let missing =
            missing_objects_with_attributes(&counting, &dir.0.join(".git"), &entries, Some(&attrs))
                .unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].path, b"a.bin");
        assert_eq!(missing[0].pointer.oid, TEST_OID);
        assert_eq!(missing[0].pointer.size, 12345);
        assert_eq!(counting.reads_for(&lfs_ptr), 1);
        assert_eq!(counting.reads_for(&lfs_non_ptr), 1);
        assert_eq!(counting.reads_for(&plain_txt), 0);
        assert_eq!(counting.read_count(), 2);
    }

    #[test]
    fn falls_back_to_single_read_scan_when_git_lfs_dir_exists_or_attrs_none() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let attrs = attrs_with_root_gitattributes(&repo, None);
        let ptr_id = put_blob(&repo, &pointer_bytes());
        let txt_id = put_blob(&repo, b"regular file");

        let mut entries = BTreeMap::new();
        entries.insert(
            b"a.bin".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ptr_id.clone(),
            },
        );
        entries.insert(
            b"b.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: txt_id.clone(),
            },
        );

        // Fallback when attrs is None.
        let counting_none = CountingStore::new(repo.store());
        let missing_none = missing_objects(&counting_none, &dir.0.join(".git"), &entries).unwrap();
        assert_eq!(missing_none.len(), 1);
        assert_eq!(missing_none[0].path, b"a.bin");
        assert_eq!(counting_none.reads_for(&ptr_id), 1);
        assert_eq!(counting_none.reads_for(&txt_id), 1);

        // Fallback when .git/lfs exists even though no filter=lfs rule is loaded.
        fs::create_dir_all(dir.0.join(".git/lfs")).unwrap();
        let counting_dir = CountingStore::new(repo.store());
        let missing_dir = missing_objects_with_attributes(
            &counting_dir,
            &dir.0.join(".git"),
            &entries,
            Some(&attrs),
        )
        .unwrap();
        assert_eq!(missing_dir.len(), 1);
        assert_eq!(missing_dir[0].path, b"a.bin");
        assert_eq!(counting_dir.reads_for(&ptr_id), 1);
        assert_eq!(counting_dir.reads_for(&txt_id), 1);
    }
}
