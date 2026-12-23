//! Git LFS pointer detection (M9 R16).
//!
//! Ord stores Git's own conversion output for a `filter=lfs` path, which is
//! the LFS pointer text. This module only recognises that text and checks
//! `.git/lfs/objects`. It never fetches, writes or deletes an LFS object.

use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use super::attributes::Attributes;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

/// Git LFS pointers are at most 1024 bytes (the spec says they stay small).
const MAX_POINTER_BYTES: usize = 1024;
/// Bound for a `.git` worktree pointer file (`gitdir: <path>`).
const MAX_GITDIR_FILE_BYTES: u64 = 4096;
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

/// Resolves `git_dir` when it is a Git worktree `.git` file (`gitdir: <path>`),
/// returning `git_dir` unchanged when it is already a directory.
fn resolve_git_dir(git_dir: &Path) -> PathBuf {
    if git_dir.is_file() {
        if let Ok(BoundedFile::Bytes(bytes)) = read_bounded(git_dir, MAX_GITDIR_FILE_BYTES) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Some(target) = text
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("gitdir:"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let target_path = Path::new(target);
                    return if target_path.is_absolute() {
                        target_path.to_path_buf()
                    } else {
                        git_dir
                            .parent()
                            .unwrap_or_else(|| Path::new(""))
                            .join(target_path)
                    };
                }
            }
        }
    }
    git_dir.to_path_buf()
}

fn has_blob_tag(encoded: &[u8]) -> bool {
    encoded
        .strip_prefix(Blob::TAG.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

/// shortcut: assumes the default .git/lfs storage, not lfs.storage;
/// upgrade when a repository sets lfs.storage.
/// Where git-lfs keeps the object for `oid` below `git_dir`.
pub fn object_path(git_dir: &Path, oid: &str) -> PathBuf {
    let prefix_a = oid.get(..2).unwrap_or_default();
    let prefix_b = oid.get(2..4).unwrap_or_default();
    git_dir
        .join("lfs")
        .join("objects")
        .join(prefix_a)
        .join(prefix_b)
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
///
/// Returns immediately with zero store reads when `attrs` has no `filter=lfs`
/// rule. When `filter=lfs` rules exist, only regular and executable paths whose
/// `PathAttrs.filter` equals `Some(b"lfs")` are inspected, using one
/// `store.get` read and direct `Blob::decode` without calling `read_file` or
/// reassembling `FileManifest` chunks.
pub fn missing_objects<'a, I>(
    store: &dyn ObjectStore,
    git_dir: &Path,
    attrs: &Attributes,
    entries: I,
) -> Result<Vec<MissingObject>, CliError>
where
    I: IntoIterator<Item = (&'a [u8], &'a Entry)>,
{
    if !attrs.has_lfs_filter_rules() {
        return Ok(Vec::new());
    }
    let resolved_git_dir = resolve_git_dir(git_dir);
    let max_encoded = MAX_POINTER_BYTES.saturating_add(256);
    let mut out = Vec::new();
    for (path, entry) in entries {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let Ok(path_attrs) = attrs.for_path(path) else {
            continue;
        };
        if path_attrs.filter.as_deref() != Some(b"lfs") {
            continue;
        }
        // Only small Blob objects can be pointers; larger objects and
        // FileManifest objects are skipped after one store read without
        // reassembling chunks.
        let Ok(encoded) = store.get(&entry.target) else {
            continue;
        };
        if encoded.len() > max_encoded || !has_blob_tag(&encoded) {
            continue;
        }
        let Ok(blob) = Blob::decode(&encoded) else {
            continue;
        };
        let Some(pointer) = parse_pointer(&blob.content) else {
            continue;
        };
        if !object_path(&resolved_git_dir, &pointer.oid).is_file() {
            out.push(MissingObject {
                path: path.to_vec(),
                pointer,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;

    use pqvcs_kernel::chunk::{ChunkerParams, CHUNKER_ID};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::{Tree, TreeEntry};
    use pqvcs_kernel::object::FileManifest;
    use pqvcs_kernel::KernelError;

    use super::*;
    use crate::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
    use pqvcs_cli_core::repo::Repo;
    use pqvcs_cli_core::wc::tree::TreeCache;

    const OID: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";

    fn pointer_bytes() -> Vec<u8> {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize 12345\n")
            .into_bytes()
    }

    fn test_git_config() -> GitConfig {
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
            filters: std::collections::BTreeMap::new(),
        }
    }

    struct CountingStore {
        objects: RefCell<HashMap<ObjectId, Vec<u8>>>,
        reads: RefCell<HashMap<ObjectId, usize>>,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                objects: RefCell::new(HashMap::new()),
                reads: RefCell::new(HashMap::new()),
            }
        }

        fn insert_raw(&self, encoded: Vec<u8>) -> ObjectId {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
            self.objects.borrow_mut().insert(id.clone(), encoded);
            id
        }

        fn total_reads(&self) -> usize {
            self.reads.borrow().values().sum()
        }

        fn reads_of(&self, id: &ObjectId) -> usize {
            self.reads.borrow().get(id).copied().unwrap_or(0)
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            Ok(self.insert_raw(encoded.to_vec()))
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.reads.borrow_mut().entry(id.clone()).or_insert(0) += 1;
            self.objects
                .borrow()
                .get(id)
                .cloned()
                .ok_or_else(|| KernelError::NotFound(id.clone()))
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            Ok(self.objects.borrow().contains_key(id))
        }
    }

    fn make_repo(label: &str) -> (PathBuf, Repo) {
        let dir = std::env::temp_dir().join(format!(
            "ord-lfs-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        (dir, repo)
    }

    fn load_attrs(repo: &Repo, git_dir: &Path, gitattributes: Option<&[u8]>) -> Attributes {
        let entries = match gitattributes {
            Some(bytes) => {
                let blob_id = repo
                    .store()
                    .put(
                        &Blob {
                            content: bytes.to_vec(),
                        }
                        .encode()
                        .unwrap(),
                    )
                    .unwrap();
                vec![TreeEntry {
                    name: b".gitattributes".to_vec(),
                    kind: EntryKind::File,
                    target: blob_id,
                }]
            }
            None => Vec::new(),
        };
        let tree_id = repo
            .store()
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap();
        let mut cache = TreeCache::new(repo.store());
        Attributes::from_tree_cached_with_git_dir(
            repo,
            git_dir,
            &mut cache,
            &tree_id,
            &test_git_config(),
        )
        .unwrap()
    }

    #[test]
    fn missing_objects_performs_zero_reads_without_lfs_rules() {
        let (dir, repo) = make_repo("zero-reads");
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let attrs = load_attrs(&repo, &git_dir, Some(b"* text=auto\n*.bin filter=other\n"));
        assert!(!attrs.has_lfs_filter_rules());

        let store = CountingStore::new();
        let ptr_id = store.insert_raw(
            Blob {
                content: pointer_bytes(),
            }
            .encode()
            .unwrap(),
        );
        let entry = Entry {
            kind: EntryKind::File,
            target: ptr_id,
        };
        let missing =
            missing_objects(&store, &git_dir, &attrs, [(b"a.bin".as_slice(), &entry)]).unwrap();
        assert!(missing.is_empty());
        assert_eq!(store.total_reads(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_objects_decodes_blob_in_one_read_and_skips_manifest_chunks() {
        let (dir, repo) = make_repo("single-read");
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let attrs = load_attrs(&repo, &git_dir, Some(b"*.bin filter=lfs\n"));
        assert!(attrs.has_lfs_filter_rules());

        let store = CountingStore::new();
        let ptr_id = store.insert_raw(
            Blob {
                content: pointer_bytes(),
            }
            .encode()
            .unwrap(),
        );
        let other_id = store.insert_raw(
            Blob {
                content: b"plain text\n".to_vec(),
            }
            .encode()
            .unwrap(),
        );
        // Chunked FileManifest whose chunk is NOT in the store: any chunk read would fail/count.
        let unstored_chunk = ObjectId::of_encoded(HashAlgorithm::Sha384, b"unstored-lfs-chunk");
        let manifest_id = store.insert_raw(
            FileManifest {
                chunker_id: CHUNKER_ID.into(),
                params: ChunkerParams {
                    max: 8 * 1024 * 1024,
                    ..ChunkerParams::default()
                },
                total_length: 5 * 1024 * 1024,
                chunks: vec![(unstored_chunk.clone(), 5 * 1024 * 1024)],
            }
            .encode()
            .unwrap(),
        );

        let ptr_entry = Entry {
            kind: EntryKind::File,
            target: ptr_id.clone(),
        };
        let other_entry = Entry {
            kind: EntryKind::File,
            target: other_id.clone(),
        };
        let manifest_entry = Entry {
            kind: EntryKind::Executable,
            target: manifest_id.clone(),
        };

        let missing = missing_objects(
            &store,
            &git_dir,
            &attrs,
            [
                (b"a.bin".as_slice(), &ptr_entry),
                (b"notes.txt".as_slice(), &other_entry),
                (b"big.bin".as_slice(), &manifest_entry),
            ],
        )
        .unwrap();

        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].path, b"a.bin");
        assert_eq!(missing[0].pointer.oid, OID);
        assert_eq!(missing[0].pointer.size, 12345);
        assert_eq!(store.reads_of(&ptr_id), 1, "small Blob decoded in one read");
        assert_eq!(store.reads_of(&other_id), 0, "non-LFS path never read");
        assert_eq!(
            store.reads_of(&manifest_id),
            1,
            "FileManifest inspected once"
        );
        assert_eq!(
            store.reads_of(&unstored_chunk),
            0,
            "FileManifest chunks never reassembled"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_objects_resolves_worktree_gitdir_file() {
        let (dir, repo) = make_repo("worktree-gitdir");
        let real_git_dir = dir.join("actual-git-dir");
        fs::create_dir_all(&real_git_dir).unwrap();
        let dot_git_file = dir.join(".git");
        fs::write(
            &dot_git_file,
            format!("gitdir: {}\n", real_git_dir.display()),
        )
        .unwrap();

        let attrs = load_attrs(&repo, &real_git_dir, Some(b"*.bin filter=lfs\n"));
        let store = CountingStore::new();
        let ptr_id = store.insert_raw(
            Blob {
                content: pointer_bytes(),
            }
            .encode()
            .unwrap(),
        );
        let entry = Entry {
            kind: EntryKind::File,
            target: ptr_id,
        };

        // Missing before object exists under resolved <real_git_dir>/lfs/objects
        let before = missing_objects(
            &store,
            &dot_git_file,
            &attrs,
            [(b"a.bin".as_slice(), &entry)],
        )
        .unwrap();
        assert_eq!(before.len(), 1);

        let obj_path = object_path(&real_git_dir, OID);
        fs::create_dir_all(obj_path.parent().unwrap()).unwrap();
        fs::write(&obj_path, b"lfs payload").unwrap();

        // Found once object exists under <real_git_dir>/lfs/objects
        let after = missing_objects(
            &store,
            &dot_git_file,
            &attrs,
            [(b"a.bin".as_slice(), &entry)],
        )
        .unwrap();
        assert!(after.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
