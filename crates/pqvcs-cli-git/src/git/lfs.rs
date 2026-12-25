//! Git LFS pointer detection (M9 R16).
//!
//! Ord stores Git's own conversion output for a `filter=lfs` path, which is
//! the LFS pointer text. This module only recognises that text and checks
//! `.git/lfs/objects`. It never fetches, writes or deletes an LFS object.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{Blob, FileManifest};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

use super::attributes::Attributes;

/// Git LFS pointers are at most 1024 bytes (the spec says they stay small).
const MAX_POINTER_BYTES: usize = 1024;
/// Upper bound on encoded blob/manifest bytes that can still hold an LFS pointer.
const MAX_ENCODED_POINTER_BYTES: usize = MAX_POINTER_BYTES + 256;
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
pub(crate) fn parse_pointer(bytes: &[u8]) -> Option<Pointer> {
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

/// Resolves the Git LFS storage directory from optional `lfs.storage` Git config,
/// falling back to `<git_dir>/lfs` when unset or empty.
///
/// Relative `lfs.storage` paths are resolved relative to `work_tree`, matching
/// `git-lfs-config(5)`.
pub fn storage_dir(git_dir: &Path, work_tree: &Path, configured: Option<&Path>) -> PathBuf {
    match configured.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => work_tree.join(path),
        None => git_dir.join("lfs"),
    }
}

/// Where git-lfs keeps the object for `oid` below `storage_dir`
/// (`<storage_dir>/objects/<oid[0..2]>/<oid[2..4]>/<oid>`).
pub(crate) fn object_path_in(storage_dir: &Path, oid: &str) -> PathBuf {
    storage_dir
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid)
}

/// Where git-lfs keeps the object for `oid` below the default `<git_dir>/lfs`
/// storage directory.
pub fn object_path(git_dir: &Path, oid: &str) -> PathBuf {
    object_path_in(&git_dir.join("lfs"), oid)
}

/// A tree path whose LFS object is absent locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingObject {
    /// Tree path of the pointer file.
    pub path: Vec<u8>,
    /// The pointer's object id and size.
    pub pointer: Pointer,
}

/// Lists `filter=lfs` pointer files in `entries` whose object is not in
/// `<git_dir>/lfs/objects`. The pointer stays in the Tree untouched.
pub fn missing_objects(
    store: &dyn ObjectStore,
    git_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
    attrs: &Attributes,
) -> Result<Vec<MissingObject>, CliError> {
    missing_objects_in(store, &git_dir.join("lfs"), entries, attrs)
}

/// Lists `filter=lfs` pointer files in `entries` whose object is not in
/// `<storage_dir>/objects`. The pointer stays in the Tree untouched.
pub fn missing_objects_in(
    store: &dyn ObjectStore,
    storage_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
    attrs: &Attributes,
) -> Result<Vec<MissingObject>, CliError> {
    if !attrs.has_lfs_filter() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (path, entry) in entries {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        if attrs.for_path(path)?.filter.as_deref() != Some(b"lfs") {
            continue;
        }
        let Some(pointer) = read_entry_pointer(store, entry) else {
            continue;
        };
        if !object_path_in(storage_dir, &pointer.oid).is_file() {
            out.push(MissingObject {
                path: path.clone(),
                pointer,
            });
        }
    }
    Ok(out)
}

/// Counts how many entries in `entries` are valid Git LFS pointer files.
pub fn count_pointers(store: &dyn ObjectStore, entries: &BTreeMap<Vec<u8>, Entry>) -> usize {
    entries
        .values()
        .filter(|entry| read_entry_pointer(store, entry).is_some())
        .count()
}

fn read_entry_pointer(store: &dyn ObjectStore, entry: &Entry) -> Option<Pointer> {
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return None;
    }
    // Only small blobs can be pointers; a larger or chunked file is
    // skipped after one object read, never reassembled.
    let encoded = store.get(&entry.target).ok()?;
    if encoded.len() > MAX_ENCODED_POINTER_BYTES {
        return None;
    }
    let content = match Blob::decode(&encoded) {
        Ok(blob) => blob.content,
        Err(_) => match FileManifest::decode(&encoded) {
            Ok(manifest) if manifest.total_length <= MAX_POINTER_BYTES as u64 => {
                read_file(store, &entry.target).ok()?
            }
            _ => return None,
        },
    };
    parse_pointer(&content)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, HashMap};

    use pqvcs_kernel::chunk::{ChunkerParams, CHUNKER_ID};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::{Blob, FileManifest};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    use pqvcs_cli_core::repo::Repo;
    use pqvcs_cli_core::wc::state::Entry;
    use pqvcs_cli_core::wc::tree::TreeCache;

    use super::*;
    use crate::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
    use pqvcs_kernel::git::ObjectFormat;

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

        fn count_for(&self, id: &ObjectId) -> usize {
            self.gets.borrow().iter().filter(|seen| *seen == id).count()
        }

        fn total(&self) -> usize {
            self.gets.borrow().len()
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

    fn temp_repo() -> (std::path::PathBuf, Repo) {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-lfs-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        (dir, repo)
    }

    fn default_git_config() -> GitConfig {
        GitConfig {
            autocrlf: AutoCrlf::False,
            eol: Eol::Lf,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            editor: None,
            excludes_file: None,
            attributes_file: None,
            lfs_storage: None,
            hooks_path: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
            filters: BTreeMap::new(),
            filter_required: std::collections::BTreeSet::new(),
            non_deterministic_filters: std::collections::BTreeSet::new(),
        }
    }

    fn put_blob(repo: &Repo, content: &[u8]) -> Entry {
        let target = repo
            .store()
            .put(
                &Blob {
                    content: content.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        Entry {
            kind: EntryKind::File,
            target,
        }
    }

    fn pointer_bytes(oid_hex: &str, size: u64) -> Vec<u8> {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid_hex}\nsize {size}\n")
            .into_bytes()
    }

    fn attrs_from_gitattributes(repo: &Repo, content: &[u8]) -> Attributes {
        let attr_entry = put_blob(repo, content);
        let root_tree = Tree::new(vec![TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: attr_entry.target,
        }])
        .unwrap();
        let root_id = repo.store().put(&root_tree.encode().unwrap()).unwrap();
        let mut cache = TreeCache::new(repo.store());
        Attributes::from_tree_cached(repo, &mut cache, &root_id, &default_git_config()).unwrap()
    }

    #[test]
    fn missing_objects_reads_each_lfs_blob_once_and_skips_non_lfs_paths() {
        let (dir, repo) = temp_repo();
        let git_dir = dir.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();

        let attrs = attrs_from_gitattributes(
            &repo,
            b"*.bin filter=lfs diff=lfs merge=lfs -text\nexempt.bin -filter\n",
        );

        let oid_missing = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let oid_present = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let present_obj = object_path(&git_dir, oid_present);
        std::fs::create_dir_all(present_obj.parent().unwrap()).unwrap();
        std::fs::write(&present_obj, b"payload").unwrap();

        let missing_entry = put_blob(&repo, &pointer_bytes(oid_missing, 1234));
        let present_entry = put_blob(&repo, &pointer_bytes(oid_present, 5678));
        let non_pointer_lfs = put_blob(&repo, b"plain small text in lfs path");
        let exempt_entry = put_blob(&repo, &pointer_bytes(oid_missing, 999));
        let mut non_lfs_entries = HashMap::new();

        let mut entries = BTreeMap::new();
        entries.insert(b"missing.bin".to_vec(), missing_entry.clone());
        entries.insert(b"present.bin".to_vec(), present_entry.clone());
        entries.insert(b"not_a_pointer.bin".to_vec(), non_pointer_lfs.clone());
        entries.insert(b"exempt.bin".to_vec(), exempt_entry.clone());
        for i in 0..20usize {
            let path = format!("src/file_{i}.rs").into_bytes();
            let entry = put_blob(&repo, format!("fn f_{i}() {{}}\n").as_bytes());
            non_lfs_entries.insert(path.clone(), entry.target.clone());
            entries.insert(path, entry);
        }

        let counting = CountingStore::new(repo.store());
        let missing = missing_objects(&counting, &git_dir, &entries, &attrs).unwrap();

        assert_eq!(missing.len(), 1);
        assert_eq!(
            missing.first().map(|m| m.path.as_slice()),
            Some(&b"missing.bin"[..])
        );
        assert_eq!(missing.first().map(|m| m.pointer.size), Some(1234));

        // Each filter=lfs Blob path is read at most once (single-pass Blob::decode).
        assert_eq!(counting.count_for(&missing_entry.target), 1);
        assert_eq!(counting.count_for(&present_entry.target), 1);
        assert_eq!(counting.count_for(&non_pointer_lfs.target), 1);
        // Non-LFS and unset-filter paths perform 0 ObjectStore::get calls.
        assert_eq!(counting.count_for(&exempt_entry.target), 0);
        for target in non_lfs_entries.values() {
            assert_eq!(counting.count_for(target), 0);
        }
        assert_eq!(
            counting.total(),
            3,
            "expected exactly 1 read per filter=lfs blob (3 total), got {}",
            counting.total()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_objects_skips_file_manifest_and_non_blob_without_extra_reads() {
        let (dir, repo) = temp_repo();
        let git_dir = dir.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();

        let attrs = attrs_from_gitattributes(&repo, b"*.bin filter=lfs\n");

        let missing_chunk = ObjectId::of_encoded(HashAlgorithm::Sha384, b"unfetched-large-chunk");
        let large_manifest = FileManifest {
            chunker_id: CHUNKER_ID.to_owned(),
            params: ChunkerParams::default(),
            total_length: 2 * 1024 * 1024,
            chunks: vec![(missing_chunk.clone(), 2 * 1024 * 1024)],
        };
        let large_manifest_id = repo.store().put(&large_manifest.encode().unwrap()).unwrap();
        let non_file_id = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();

        let mut entries = BTreeMap::new();
        entries.insert(
            b"large_manifest.bin".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: large_manifest_id.clone(),
            },
        );
        entries.insert(
            b"unexpected_tree.bin".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: non_file_id.clone(),
            },
        );

        let counting = CountingStore::new(repo.store());
        let missing = missing_objects(&counting, &git_dir, &entries, &attrs).unwrap();
        assert!(missing.is_empty());
        // Large FileManifest must be skipped after 1 read without ever fetching its chunk.
        assert_eq!(counting.count_for(&large_manifest_id), 1);
        assert_eq!(counting.count_for(&missing_chunk), 0);
        // Non-Blob, non-FileManifest object must be skipped after 1 read.
        assert_eq!(counting.count_for(&non_file_id), 1);
        assert_eq!(counting.total(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_objects_skips_all_reads_when_no_lfs_filter_exists() {
        let (dir, repo) = temp_repo();
        let git_dir = dir.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();

        let attrs = attrs_from_gitattributes(&repo, b"*.txt text\n*.bin filter=custom\n");
        let mut entries = BTreeMap::new();
        for i in 0..10usize {
            let path = format!("file_{i}.bin").into_bytes();
            let entry = put_blob(&repo, b"small content");
            entries.insert(path, entry);
        }

        let counting = CountingStore::new(repo.store());
        let missing = missing_objects(&counting, &git_dir, &entries, &attrs).unwrap();
        assert!(missing.is_empty());
        assert_eq!(counting.total(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_dir_falls_back_to_git_dir_and_resolves_relative_or_absolute() {
        let work_tree = Path::new("/tmp/repo");
        let git_dir = Path::new("/tmp/repo/.git");
        assert_eq!(
            storage_dir(git_dir, work_tree, None),
            PathBuf::from("/tmp/repo/.git/lfs")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new(""))),
            PathBuf::from("/tmp/repo/.git/lfs")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new(".lfs-cache"))),
            PathBuf::from("/tmp/repo/.lfs-cache")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new("/var/cache/lfs"))),
            PathBuf::from("/var/cache/lfs")
        );
    }

    #[test]
    fn object_path_in_uses_custom_storage_objects_subdir() {
        let oid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert_eq!(
            object_path_in(Path::new("/var/cache/lfs"), oid),
            PathBuf::from("/var/cache/lfs/objects/ab/cd").join(oid)
        );
    }
}
